# dimtao-changwon.github.io

- The website of 딤타오 창원점, published by GitHub Pages from `main`.
- The repo is public, so it may hold only the store's public information.
- The hooks and CI below enforce that, and gitleaks checks for secrets.

## Files

| Path | Why it exists |
|---|---|
| `index.html` | The whole site. |
| `pii_check/` | Finds personal data in files, path names, ref names, commit identities, commit messages and tags; `ALLOWED` in `scan.py` lists the store's public information. |
| `tests/` | Tests for the scanner (`test_scan.py`), its command line (`test_main.py`) and the git hooks (`test_hooks.py`); `conftest.py` holds the shared test repo. |
| `.githooks/` | `pre-commit` blocks a commit that adds a secret or personal data; `pre-push` scans every ref before a push; `lib.sh` holds their shared steps; `install-gitleaks.sh` holds the pinned gitleaks version and checksum for CI and Claude sessions. |
| `.github/workflows/checks.yml` | After every push to any branch: the tests, then `pre-push`; on `main` also the scan against the private word list. |
| `_config.yml` | Keeps the tooling off the published site. |
| `.gitignore` | Keeps Python caches out of the repo. |
| `.claude/CLAUDE.md` | Rules for Claude sessions in this repo. |
| `.claude/settings.json`, `.claude/hooks/session-start.sh` | At the start of a Claude session: set the store's commit identity, turn the git hooks on and, on Linux, install gitleaks. |

## Who can change `main`

- The GitHub ruleset "main: owner-approved pull requests only" blocks direct pushes, force pushes and deletion for everyone but the organization's admin.
- Any other change needs a pull request with the owner's approval and a passing `checks` job; a new push cancels the approval, and the merge is a squash.
- Auto-merge is on, so a pull request with auto-merge enabled merges when the owner approves it.

## Enable the hooks (once per clone)

1. Install gitleaks 8.30.1 and Python 3.11.
2. Run `git config core.hooksPath .githooks`.
3. On the owner's Mac, also run `git config dimtao.privateTerms ~/.config/dimtao/private-terms.txt`.

## The private word list

- It holds one term per line, such as family names and old account names; a line that starts with `#` is a comment, and a `#` after a term is an error.
- It never enters the repo.
- CI reads it from the secret `DIMTAO_PRIVATE_TERMS` of the environment `pii-check`, which only `main` can use, so no other branch can read it.
- A finding prints `term #N`, the term's line in the list, never the term.
- After a change to the list, update the secret: `gh secret set DIMTAO_PRIVATE_TERMS --env pii-check -R dimtao-changwon/dimtao-changwon.github.io < ~/.config/dimtao/private-terms.txt`.

## When a check finds something

- Remove the data; a new value in `ALLOWED` needs the owner's go.
- A path or ref name with a finding shows as `path #N` or `ref #N`, so the log never shows the name.
  - For `staged`, N counts the added and changed paths in the order of `git diff --cached`.
  - For `history`, N counts paths in the order the scan first meets them, newest commit first.
- The scans read every branch, tag and stash, so a finding on any of them blocks every push until it is removed.
- A ref that does not lead to a commit (`ref-not-a-commit`) and a file no rule can read (`unreviewed-file-type`) are findings too.
- When the data is in a pushed commit, tell the owner at once, because a new commit does not remove it from history.
