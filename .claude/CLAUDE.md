# Working on this repo

- `main` is what GitHub Pages publishes, so a change on `main` is live at https://dimtao-changwon.github.io/ within a minute or two.
- The whole site is the single file `index.html`; the other files are the checks described in `README.md`, and `_config.yml` keeps them off the site.
- Every commit uses the store's identity, which `.claude/hooks/session-start.sh` sets at session start; never commit under a personal name or email.

## Who can change `main`

- GitHub accepts a direct push to `main` only from the owner's account (ruleset "main: owner-approved pull requests only").
- In the owner's session, commit and push every change straight to `main`; don't make a separate branch and don't ask first.
- In any other session, or when you can't tell whose session it is:
  - Push a branch, open a pull request into `main`, and turn on auto-merge with `gh pr merge --auto --squash`.
  - Tell the user that the change goes live after the owner approves it; a new push cancels an approval.
  - When a push to `main` is rejected, don't retry it and don't look for a way around the rule.
- A pull request changes `index.html` only; a change to `.github`, `.githooks`, `.claude`, `pii_check`, `tests` or `_config.yml` needs the owner's request.

## No personal data

- The repo is public and Pages publishes it (owner decision, 2026-12-20; Cloudflare Pages with a private repo was set aside for now).
- The only identifying data allowed is the store's public information, listed in `ALLOWED` in `pii_check/scan.py`.
- `.claude/settings.json` runs `.claude/hooks/session-start.sh` at session start: it turns the git hooks on and, on Linux, installs gitleaks 8.30.1.
- When that script fails, or the hooks report that gitleaks is missing, stop and tell the user; the hooks need `python3` and gitleaks 8.30.1.
- Never commit or push with `--no-verify`.
- A finding is fixed by removing the data; a new allowed value needs the owner's go.
- When personal data reaches a pushed commit, tell the owner at once, because a new commit does not remove it from history.
