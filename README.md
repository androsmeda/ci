# ci

The shared CI baseline for the androsmeda repos. Every repo runs the same checks on each pull request, so a session can merge once CI passes even in a repo that has no tests of its own.

## What it checks

`baseline/check.py` looks at every file git tracks. It uses only the Python standard library.

- `secrets`: strings shaped like API keys, tokens and private keys. These are the same patterns the owner's `git_guard` commit hook uses. A finding gives the file, line and kind of secret, never the value.
- `syntax`: Python files compile, JSON and TOML files parse, and shell scripts pass `bash -n`. JSON files that allow comments (`tsconfig`, `jsconfig`, `.vscode/`, `.devcontainer/`) are skipped.
- `docs`: Markdown links to files that don't exist, and "until / by / before / expires / due <date>" promises whose date has passed. Any `archive/` folder, `audits/`, `BACKLOG.md`, `CHANGELOG.md` and dated records are history and are skipped.

After the checks, the workflow runs the repo's own test command if it has one.

To silence one line on purpose, put `ci: ok` on it (`# ci: ok`, `<!-- ci: ok -->`). To skip whole files, list glob patterns in `.ci-allow` at the repo root, one per line.

## Adding it to a repo

Copy `templates/ci.yml` to `.github/workflows/ci.yml` in the repo and set `test-command`, for example:

```yaml
    with:
      test-command: python -B -m unittest discover -s tests
```

Leave it empty if the repo has no tests. Before opening the PR, run the checks locally:

```
python -B -I D:/dev/ci/baseline/check.py --root D:/dev/<repo>
```

## How the sharing works

This repo is private. Its Actions access setting is "accessible from repositories owned by the user" (`access_level: user`), so the owner's other private repos can call `.github/workflows/baseline.yml` and the action in `action.yml`. Repos call `@main`, so a fix here reaches every repo on its next run.

A workflow called from another repo can't read this repo's files; it only has the calling repo's checkout. That's why the check script ships inside the action, which GitHub downloads for the run.

Nothing here may name our hosts, addresses or setup. The checks are generic on purpose.

## Tests

```
python -B -I -m unittest discover -s baseline -p "test_*.py" -v
```

CI (`.github/workflows/self-test.yml`) runs these tests plus the checks on this repo itself.
