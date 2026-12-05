# ci

The shared CI baseline for the androsmeda repos. Every repo runs the same checks on each pull request, so a session can merge once CI passes even in a repo that has no tests of its own.

## What it checks

`baseline/check.py` looks at every file git tracks. It uses only the Python standard library.

- `secrets`: strings shaped like API keys, tokens and private keys. A finding gives the file, line and kind of secret, never the value.
- `syntax`: Python files compile, JSON and TOML files parse, and shell scripts pass `bash -n`. JSON files that allow comments (`tsconfig`, `jsconfig`, `.vscode/`, `.devcontainer/`) are skipped.
- `docs`: Markdown links to files that don't exist, and "until / by / before / expires / due <date>" promises whose date has passed. Any `archive/` folder, `audits/`, `BACKLOG.md`, `CHANGELOG.md` and dated records are history and are skipped.

After the checks, the workflow runs the repo's own test command if it has one.

To silence one line on purpose, put `ci: ok` on it (`# ci: ok`, `<!-- ci: ok -->`). To skip whole files, list glob patterns in `.ci-allow` at the repo root, one per line. `docs-check: ok` silences docs findings only, never the secret scan.

### New exemptions need the owner

On a pull request, the check also fails for every `ci: ok` mark and every `.ci-allow` entry the pull request adds. Without this, a session could mark a real key as a fake, get a green check and merge it. Marks and entries that are already on the base branch don't count.

To approve, the owner adds the label `ci-allow-ok` to the pull request, then closes and reopens it. The re-run button won't work, because it reuses the labels from the original run. With the label, the new exemptions are listed as notes in the log and the check passes.

## Adding it to a repo

Copy `templates/ci.yml` to `.github/workflows/ci.yml` in the repo and set `test-command`, for example:

```yaml
    with:
      test-command: python -B -m unittest discover -s tests
```

Leave it empty if the repo has no tests.

The template runs on pull requests only. Changes reach the main branches through a pull request, so a run on the push after the merge would check the same code again and spend Actions minutes.

To use a self-hosted runner, set `runs-on` to the runner's labels as JSON. The default is `'"ubuntu-latest"'`:

```yaml
    with:
      runs-on: '["self-hosted","linux"]'
```

Before opening the PR, run the checks locally:

```
python -B -I path/to/ci/baseline/check.py --root path/to/<repo>
```

## How the sharing works

This repo is public, so every repo, public or private, can call `.github/workflows/baseline.yml` and the action in `action.yml`. (A private repo's workflows can only be called from other private repos.) Repos call `@main`, so a fix here reaches every repo on its next run.

A workflow called from another repo can't read this repo's files; it only has the calling repo's checkout. That's why the check script ships inside the action, which GitHub downloads for the run.

Nothing here may name our hosts, addresses or setup. The checks are generic on purpose.

## Tests

```
python -B -I -m unittest discover -s baseline -p "test_*.py" -v
```

CI (`.github/workflows/self-test.yml`) runs these tests plus the checks on this repo itself.
