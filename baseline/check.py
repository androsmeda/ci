"""Baseline checks for one repo: secret scan, syntax checks, docs check. Standard library only, read-only.

    python3 -B -I baseline/check.py [--root DIR] [--checks secrets,syntax,docs] [--today YYYY-MM-DD]

Checks every file git tracks (git ls-files) and prints one line per finding, `path:line: rule: message`, then
a summary on stderr. Exit 0 = clean, 1 = findings, 2 = could not run (not a git repo, bad arguments).

  secrets  strings shaped like API keys, tokens and private keys (the patterns of the owner's git_guard hook).
           The value is never printed, only the file, line and kind.
  syntax   Python compiles, JSON and TOML parse, shell scripts pass `bash -n`. JSON-with-comments files
           (tsconfig, jsconfig, .vscode/, .devcontainer/) are skipped.
  docs     Markdown: relative links whose target does not exist, and "until / by / before / expires / due
           <date>" promises whose date has passed. History is exempt: any archive/ folder, audits/,
           BACKLOG.md, CHANGELOG.md and dated records (name ends in _YYYY-MM-DD.md or -YYYY-MM-DD.md).

Silence one line on purpose with `ci: ok` on that line (`# ci: ok`, `<!-- ci: ok -->`; for docs findings only,
`docs-check: ok` works too). Skip whole files with glob patterns in `.ci-allow` at the repo root, one per line
(# starts a comment).

  --base REF  (pull requests) also fail on every `ci: ok` mark and `.ci-allow` entry the change adds since REF,
           so a session cannot quietly exempt a real secret and merge. The owner approves one by putting the
           label ci-allow-ok on the pull request; the workflow then passes --approved and they become notes.

In GitHub Actions each finding is also printed as an ::error annotation, so it shows on the pull request.
Test: python3 -B -I -m unittest discover -s baseline -p "test_*.py" -v
"""
import argparse
import datetime
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.parse

CHECKS = ("secrets", "syntax", "docs")
OK_MARK = "ci: ok"                           # silences any finding on its line
OK_MARKS = (OK_MARK, "docs-check: ok")       # docs findings also accept the docs-check marker
APPROVE_LABEL = "ci-allow-ok"
MAX_BYTES = 2 * 1024 * 1024

SECRET_PATTERNS = [
    ("Anthropic key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("Discord bot token", re.compile(r"\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}\b")),
    ("GitLab token", re.compile(r"glpat-[A-Za-z0-9_\-]{20,}")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{24,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("assigned secret", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|passw(?:or)?d|token|bearer)\b[\"']?\s*[:=]\s*[\"']"
        r"(?=[^\"'\s]*[0-9])(?=[^\"'\s]*[A-Za-z])[^\"'\s]{16,}[\"']")),
]

JSONC_NAMES = re.compile(r"^(tsconfig|jsconfig)[^/]*\.json$")
JSONC_DIRS = (".vscode/", ".devcontainer/")
SHELL_EXT = (".sh", ".bash")

LINK = re.compile(r"\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
DATE_PROMISE = re.compile(
    r"\b(until|by|before|expires?|expiry|deadline|due)\b[\s:*_`(]*(\d{4}-\d{2}-\d{2})", re.IGNORECASE)
# An expired date only counts on a line that promises something (a pending action), not on history.
PENDING_WORD = re.compile(
    r"(?<!\w)(then|rollback|retire|revisit|expires?|expiry|deadline|due|will|decide|renew|rotate)(?!\w)",
    re.IGNORECASE)
HISTORY_NAMES = {"BACKLOG.md", "CHANGELOG.md"}
DATED_RECORD = re.compile(r"[-_]\d{4}-\d{2}-\d{2}\.md$")


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, encoding="utf-8",
                          errors="replace")


def tracked_files(root):
    p = git(root, "ls-files", "-z")
    if p.returncode != 0:
        raise RuntimeError("not a git repo, or git failed: " + p.stderr.strip())
    return [f for f in p.stdout.split("\0") if f]


def load_allow(root):
    path = os.path.join(root, ".ci-allow")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]


def allowed(rel, patterns):
    return any(fnmatch.fnmatch(rel, p) or rel.startswith(p.rstrip("/") + "/") for p in patterns)


def read_bytes(path):
    """File bytes, or None for a binary, missing or very large file."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    return None if b"\0" in data[:8192] else data


def scan_raw_secrets(path):
    """Secret scan for files read_bytes() skips (large or binary): chunked, decoded with errors=replace.
    A partial line at a chunk end carries its last 4 KB into the next chunk."""
    findings, n, carry = [], 1, b""
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                lines = (carry + chunk).split(b"\n")
                if chunk:
                    carry = lines.pop()[-4096:]
                else:
                    carry = b""
                for line in lines:
                    findings += list(check_secrets("", line.decode("utf-8", errors="replace"), n))
                    n += 1
                if not chunk:
                    return findings
    except OSError:
        return findings


def marked_ok(line):
    return any(m in line for m in OK_MARKS)


# ---------------------------------------------------------------- secrets

def check_secrets(rel, text, start=1):
    for n, line in enumerate(text.splitlines(), start):
        if OK_MARK in line:
            continue
        for name, pat in SECRET_PATTERNS:
            if pat.search(line):
                yield n, "secret", "looks like a %s (value not shown); remove it, or mark the line 'ci: ok' if it is a fake" % name
                break


# ---------------------------------------------------------------- syntax

def find_bash():
    """bash for `bash -n`. On Windows only Git's own bash: the bash on PATH there may be WSL's."""
    if os.name == "nt":
        g = shutil.which("git")
        if not g:
            return None
        d = os.path.dirname(os.path.realpath(g))
        for _ in range(4):                  # git.exe sits in Git\cmd, Git\bin or Git\mingw64\bin
            for cand in (os.path.join(d, "bin", "bash.exe"), os.path.join(d, "usr", "bin", "bash.exe")):
                if os.path.isfile(cand):
                    return cand
            d = os.path.dirname(d)
        return None
    return shutil.which("bash")


def check_syntax(root, rel, data, bash):
    lower = rel.lower()
    if lower.endswith(".py"):
        try:
            compile(data, rel, "exec", dont_inherit=True)
        except SyntaxError as e:
            yield e.lineno or 1, "syntax", "Python: %s" % e.msg
        except ValueError as e:
            yield 1, "syntax", "Python: %s" % e
    elif lower.endswith(".json"):
        if JSONC_NAMES.match(os.path.basename(rel)) or rel.startswith(JSONC_DIRS) or "/.vscode/" in rel:
            return
        try:
            json.loads(data.decode("utf-8-sig"))
        except UnicodeDecodeError:
            yield 1, "syntax", "JSON: not UTF-8"
        except json.JSONDecodeError as e:
            yield e.lineno, "syntax", "JSON: %s" % e.msg
    elif lower.endswith(".toml"):
        try:
            tomllib.loads(data.decode("utf-8-sig"))
        except UnicodeDecodeError:
            yield 1, "syntax", "TOML: not UTF-8"
        except tomllib.TOMLDecodeError as e:
            m = re.search(r"line (\d+)", str(e))
            yield getattr(e, "lineno", None) or (int(m.group(1)) if m else 1), "syntax", "TOML: %s" % str(e).split(" (at")[0]
    elif lower.endswith(SHELL_EXT) and bash:
        p = subprocess.run([bash, "-n", "--", rel], cwd=root, capture_output=True, text=True, encoding="utf-8",
                           errors="replace")
        if p.returncode != 0:
            msg = p.stderr.strip().splitlines()[-1] if p.stderr.strip() else "bash -n failed"
            m = re.search(r"line (\d+)", p.stderr)
            yield int(m.group(1)) if m else 1, "syntax", "shell: %s" % msg.split(": ", 2)[-1]


# ---------------------------------------------------------------- docs

def is_history(rel):
    return ("/archive/" in "/" + rel or rel.startswith("audits/") or os.path.basename(rel) in HISTORY_NAMES
            or bool(DATED_RECORD.search(rel)))


def load_local_only(root):
    """Root-level paths in .gitignore (`/name`): they exist on the owner's PC but not in a fresh checkout."""
    path = os.path.join(root, ".gitignore")
    out = set()
    if os.path.isfile(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith("/") and not line.startswith("/*"):
                    out.add(line.strip("/"))
    return out


def page_for_folder_link(target, full):
    """A link ending in / may name a page as static-site generators (Hugo) build them: name.md, or an index
    page inside the folder."""
    if not target.endswith("/"):
        return False
    if os.path.isfile(full.rstrip("/\\") + ".md"):
        return True
    return os.path.isdir(full) and any(f.startswith(("_index", "index", "README")) for f in os.listdir(full))


def submodule_paths(root):
    path = os.path.join(root, ".gitmodules")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        return [m.group(1).strip().rstrip("/") for m in re.finditer(r"^\s*path\s*=\s*(.+)$", f.read(), re.M)]


def check_docs(root, rel, text, today, local_only=(), submodules=()):
    base = os.path.dirname(os.path.join(root, rel))
    in_fence = False
    for n, line in enumerate(text.splitlines(), 1):
        s = line.lstrip()
        if s.startswith("```") or s.startswith("~~~"):
            in_fence = not in_fence
            continue
        if in_fence or marked_ok(line):
            continue
        for m in LINK.finditer(line):
            target = m.group(1)
            if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith(("#", "/")):
                continue   # URL, anchor, or a site-absolute path: not a repo file
            target = urllib.parse.unquote(re.split(r"[#?]", target, maxsplit=1)[0])
            if not target:
                continue
            full = os.path.normpath(os.path.join(base, target))
            try:
                rel_target = os.path.relpath(full, root).replace("\\", "/")
            except ValueError:
                continue
            if (rel_target.startswith("..") or rel_target in local_only
                    or any(rel_target == p or rel_target.startswith(p + "/") for p in submodules)):
                continue
            if not os.path.exists(full) and not page_for_folder_link(target, full):
                yield n, "broken-link", "link target does not exist: " + m.group(1)
        for m in DATE_PROMISE.finditer(line):
            try:
                due = datetime.date.fromisoformat(m.group(2))
            except ValueError:
                continue
            if due < today and PENDING_WORD.search(line):
                yield n, "expired-date", "'%s %s' is in the past: update it, or move it to an issue" % (
                    m.group(1).lower(), m.group(2))


# ---------------------------------------------------------------- new exemptions (pull requests)

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def new_exemptions(root, base):
    """`ci: ok` marks and `.ci-allow` entries added since `base`, as (path, line, rule, message)."""
    p = git(root, "diff", "--no-color", "--no-ext-diff", "--unified=0", "--no-renames", base, "HEAD", "--")
    if p.returncode != 0:
        raise RuntimeError("git diff against %s failed: %s" % (base, p.stderr.strip()))
    found, rel, n = [], None, 0
    for line in p.stdout.splitlines():
        if line.startswith("+++ "):
            rel = line[6:] if line.startswith("+++ b/") else None   # None: the file was deleted
            continue
        m = HUNK.match(line)
        if m:
            n = int(m.group(1))
            continue
        if rel is None or not line.startswith("+"):
            continue
        added = line[1:]
        if rel == ".ci-allow" and added.strip() and not added.lstrip().startswith("#"):
            found.append((rel, n, "new-exemption", "adds a .ci-allow entry, which skips whole files"))
        elif OK_MARK in added:
            found.append((rel, n, "new-exemption", "adds a 'ci: ok' mark, which silences this line"))
        n += 1
    hint = " (the owner approves it with the label %s on the pull request, then closes and reopens it)" % APPROVE_LABEL
    return [(r, k, rule, msg + hint) for r, k, rule, msg in found]


# ---------------------------------------------------------------- main

def run(root, checks, today):
    files = tracked_files(root)
    allow = load_allow(root)
    bash = find_bash() if "syntax" in checks else None
    local_only = load_local_only(root)
    submodules = submodule_paths(root)
    findings, checked = [], 0
    for rel in files:
        if allowed(rel, allow):
            continue
        data = read_bytes(os.path.join(root, rel))
        if data is None:
            if "secrets" in checks:
                findings += [(rel,) + f for f in scan_raw_secrets(os.path.join(root, rel))]
            continue
        checked += 1
        text = data.decode("utf-8", errors="replace")
        if "secrets" in checks:
            findings += [(rel,) + f for f in check_secrets(rel, text)]
        if "syntax" in checks:
            findings += [(rel,) + f for f in check_syntax(root, rel, data, bash)]
        if "docs" in checks and rel.lower().endswith(".md") and not is_history(rel):
            findings += [(rel,) + f for f in check_docs(root, rel, text, today, local_only, submodules)]
    notes = []
    if "syntax" in checks and not bash and any(f.lower().endswith(SHELL_EXT) for f in files):
        notes.append("bash not found: shell scripts were not syntax-checked")
    return findings, checked, notes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".")
    ap.add_argument("--checks", default=",".join(CHECKS), help="comma-separated: " + ", ".join(CHECKS))
    ap.add_argument("--today", help="override today's date, YYYY-MM-DD (tests)")
    ap.add_argument("--base", help="pull requests: also fail on exemptions added since this commit")
    ap.add_argument("--approved", action="store_true",
                    help="the owner approved this pull request's new exemptions: report them as notes")
    a = ap.parse_args(argv)
    checks = [c.strip() for c in a.checks.split(",") if c.strip()]
    bad = [c for c in checks if c not in CHECKS]
    if bad:
        print("unknown check(s): %s (known: %s)" % (", ".join(bad), ", ".join(CHECKS)), file=sys.stderr)
        return 2
    today = datetime.date.fromisoformat(a.today) if a.today else datetime.date.today()
    root = os.path.abspath(a.root)
    try:
        findings, checked, notes = run(root, checks, today)
        if a.base:
            exempt = new_exemptions(root, a.base)
            if a.approved:
                notes += ["approved by label %s: %s:%d: %s" % (APPROVE_LABEL, r, k, m.split(" (")[0])
                          for r, k, _, m in exempt]
            else:
                findings += exempt
    except RuntimeError as e:
        print(str(e), file=sys.stderr)
        return 2
    annotate = os.environ.get("GITHUB_ACTIONS") == "true"
    for rel, n, rule, msg in findings:
        print("%s:%d: %s: %s" % (rel, n, rule, msg))
        if annotate:
            print("::error file=%s,line=%d,title=%s::%s" % (rel, n, rule, msg.replace("%", "%25")))
    for note in notes:
        print("note: " + note, file=sys.stderr)
    print("%d finding(s) in %d file(s) checked (%s)" % (len(findings), checked, ", ".join(checks)), file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
