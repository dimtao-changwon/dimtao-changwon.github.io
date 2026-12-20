# Shared by the pre-commit and pre-push hooks, and by CI through pre-push; sourced, never run.
# The caller sets "hook" to its own name before it sources this file.

# The folder that holds pii_check: the parent of this hooks folder.
checker_root=$(cd "$(dirname "$0")/.." && pwd)
top=$(git rev-parse --show-toplevel)
cd "$top"

if ! command -v gitleaks > /dev/null 2>&1; then
  echo "$hook: gitleaks is not on PATH; install gitleaks 8.30.1, the version that CI runs" >&2
  exit 1
fi
# Both files, and both variables, can switch findings off inside gitleaks.
for bypass in .gitleaksignore .gitleaks.toml; do
  if [ -e "$bypass" ]; then
    echo "$hook: remove $bypass; a secret finding is fixed by removing the secret" >&2
    exit 1
  fi
done
unset GITLEAKS_CONFIG GITLEAKS_CONFIG_TOML
# gitleaks reads git's diff text. A path marked "-diff", "binary" or "diff=<driver>" prints
# no content there, so such a line would hide that path from the secret scan.
no_diff='(^|[[:space:]])(-diff|binary|diff=[^[:space:]]*)([[:space:]]|$)'
if git grep -qE --cached -e "$no_diff" -- '.gitattributes' '**/.gitattributes' \
  || git grep -qE --untracked -e "$no_diff" -- '.gitattributes' '**/.gitattributes' \
  || grep -qsE -e "$no_diff" "$(git rev-parse --git-path info/attributes)"; then
  echo "$hook: remove the -diff, binary or diff= lines from the git attributes; they hide files from the secret scan" >&2
  exit 1
fi
# A forced colour setting puts colour codes into that diff text, and gitleaks then finds nothing.
export GIT_CONFIG_COUNT=2
export GIT_CONFIG_KEY_0=color.ui GIT_CONFIG_VALUE_0=never
export GIT_CONFIG_KEY_1=color.diff GIT_CONFIG_VALUE_1=never
# A replace ref would show the scans a stand-in while a push sends the real commit.
export GIT_NO_REPLACE_OBJECTS=1

# Runs pii_check in mode $1, with the private word list when git config names one.
run_pii_check() {
  mode=$1
  code=0
  list=$(git config --type=path --get dimtao.privateTerms) || code=$?
  case $code in
    0) set -- --private-terms "$list" ;;
    1)
      echo "$hook: git config dimtao.privateTerms is not set, so the private word list is not checked" >&2
      set -- --no-private-terms
      ;;
    *)
      echo "$hook: git config dimtao.privateTerms failed with exit $code" >&2
      exit 1
      ;;
  esac
  (cd "$checker_root" && python3 -m pii_check "$@" --repo "$top" "$mode")
}
