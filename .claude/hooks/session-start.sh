#!/bin/sh
# Claude SessionStart hook (see .claude/settings.json): sets the store's commit identity, turns on
# this repo's git hooks and puts gitleaks on PATH, so a session's commits are checked before they leave.
set -eu
cd "$CLAUDE_PROJECT_DIR"
git config core.hooksPath .githooks
git config user.name '딤타오 창원점'
git config user.email 'dimtao-changwon@users.noreply.github.com'
if command -v gitleaks > /dev/null 2>&1; then
  echo "session-start: git hooks on; gitleaks found on PATH"
  exit 0
fi
if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
  echo "session-start: gitleaks is not on PATH; install gitleaks 8.30.1, or the git hooks block every commit" >&2
  exit 1
fi
dest="$HOME/.cache/dimtao-gitleaks"
.githooks/install-gitleaks.sh "$dest"
echo "export PATH=\"$dest:\$PATH\"" >> "$CLAUDE_ENV_FILE"
echo "session-start: git hooks on; gitleaks installed in $dest"
