#!/usr/bin/env bash
# Mirror the open pull requests of the Nostr (ngit) repository into a GitHub
# FORK, one branch per PR, so GitHub's workflows can run on them.
#
#   ./mirror-ngit-prs.sh <fork>            # git remote name or URL of the fork
#   ./mirror-ngit-prs.sh -n <fork>         # dry run: show what would be pushed
#   ./mirror-ngit-prs.sh --prune <fork>    # also delete mirror branches whose
#                                          #   PR is no longer open
#   FIPS_PR_FORK=<fork> ./mirror-ngit-prs.sh
#
# ngit's git helper, with nostr.auto-pr-branches on, offers every open or
# draft PR as a branch pr/<name>(<8 hex of the event id>) at the tip of its
# latest revision. The script turns that on in a throwaway repository only
# (your clone's config is not touched), fetches the PRs there, and pushes
# each to the fork as
#
#   ngit/<name>-<8 hex of the event id>
#
# (force-updated when the contributor pushes a new revision), and keeps it
# locally as refs/ngit/<same>, which is not a branch, for
# `git diff main...refs/ngit/…`.
#
# It pushes to a fork and never to fr34aky/fips-exit, on purpose. A branch in
# the main repository runs as a same-repo PR: it skips "Require approval for
# all external contributors", gets a write-scoped GITHUB_TOKEN, and may use
# the repository's environments. From a fork it runs as any outside
# contribution does. The script refuses a target whose fetch or push URL is
# the main repository or origin's.
#
# It does not open the GitHub PR. The workflows run as they are ON THE PR
# BRANCH, so read what it does to .github/ first (the script says when a PR
# touches it), then:
#
#   gh pr create --repo fr34aky/fips-exit --head <fork owner>:<branch> \
#     --title "<subject> (ngit <id>)" --body "Mirrored from ngit; review happens there."
#
# --prune deletes only fork branches ngit/<…>-<8 hex> whose id is not an open
# or draft PR; a PR skipped on this run keeps its branch.
#
# Nothing flows back: CI results and GitHub comments are not posted to ngit.
#
# Needs ngit and git-remote-nostr (`cargo install ngit --locked`, see
# docs/nostr-mirror.md) and jq. No Nostr key: listing PRs is a read.
set -euo pipefail
cd "$(dirname "$0")"

NOSTR_REPO=${FIPS_NOSTR_REPO:-nostr://npub1yptpz34agws3z95dqxgvyhwnhkulav5vueryjpzrl32p57euwteqwha52w/relay.ngit.dev/fips-exit}
UPSTREAM=github.com/fr34aky/fips-exit
BASE=${FIPS_PR_BASE:-origin/main}

dry=0 prune=0 fork=${FIPS_PR_FORK:-}
for arg in "$@"; do
  case $arg in
    -n | --dry-run) dry=1 ;;
    --prune) prune=1 ;;
    -h | --help) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) fork=$arg ;;
  esac
done
[ -n "$fork" ] || { echo "usage: $0 [-n] [--prune] <fork remote or URL>" >&2; exit 2; }

die() { echo "mirror-ngit-prs: $*" >&2; exit 1; }
[ -d "$HOME/.cargo/bin" ] && PATH=$PATH:$HOME/.cargo/bin
command -v ngit > /dev/null || die "ngit not found (cargo install ngit --locked)"
command -v git-remote-nostr > /dev/null || die "git-remote-nostr not found (cargo install ngit --locked)"
command -v jq > /dev/null || die "jq not found"

# host/owner/repo of a URL, lower case, without user, port, www. or .git:
# https://, ssh:// and scp-like git@host:owner/repo all give the same.
slug() {
  local url=$1 rest host path
  url=${url%/} url=${url%.git}
  if [[ $url == *://* ]]; then
    rest=${url#*://} rest=${rest#*@}
    host=${rest%%/*} path=${rest#*/}
    host=${host%%:*}
  else
    rest=${url#*@}
    host=${rest%%:*} path=${rest#*:}
  fi
  host=${host#www.}
  echo "$host/${path#/}" | tr '[:upper:]' '[:lower:]'
}
# Every URL a remote name stands for (fetch and push), or the argument itself.
urls() {
  if git remote get-url "$1" > /dev/null 2>&1; then
    git remote get-url --all "$1"
    git remote get-url --push --all "$1"
  else
    echo "$1"
  fi
}
refused=$UPSTREAM
if git remote get-url origin > /dev/null 2>&1; then
  while read -r u; do refused+=$'\n'$(slug "$u"); done < <(urls origin)
fi
while read -r u; do
  ! grep -qxF "$(slug "$u")" <<< "$refused" ||
    die "$fork points at $u, the main repository or origin; push PR branches to a fork (see the header)"
done < <(urls "$fork")

# The base the .github/ check compares against: fetched now, and required.
if [[ $BASE == */* ]] && git remote get-url "${BASE%%/*}" > /dev/null 2>&1; then
  git fetch -q "${BASE%%/*}" "${BASE#*/}" 2> /dev/null || echo "warning: could not fetch $BASE" >&2
fi
git rev-parse -q --verify "$BASE^{commit}" > /dev/null ||
  die "$BASE does not resolve, so .github/ changes cannot be checked (set FIPS_PR_BASE)"

# Subjects of the open and draft PRs, by the 8 hex of their id, with control
# characters replaced: they are the contributors' text, printed to this
# terminal.
prs=$(ngit --repo "$NOSTR_REPO" pr list --status open,draft --json 2> /dev/null) ||
  die "ngit pr list failed"
[ "$(jq -r 'type' <<< "$prs" 2> /dev/null)" = array ] || die "ngit pr list did not give a list of PRs"
lines=$(jq -r '.[] | "\(.branch)\t\(.subject // "" | explode | map(if . < 32 or . == 127 then 32 else . end) | implode)"' <<< "$prs") ||
  die "ngit pr list gave PRs jq cannot read"
declare -A subject=() keep=()
while IFS=$'\t' read -r branch subj; do
  [[ $branch =~ \(([0-9a-f]{8})\)$ ]] || continue
  subject[${BASH_REMATCH[1]}]=$subj
  keep[${BASH_REMATCH[1]}]=1
done <<< "$lines"

# The PRs' tips, as ngit's helper works them out, fetched into a throwaway
# repository that has nostr.auto-pr-branches on.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git init -q --bare "$tmp/pr.git"
git -C "$tmp/pr.git" config nostr.auto-pr-branches true
git -C "$tmp/pr.git" fetch -q "$NOSTR_REPO" '+refs/heads/pr/*:refs/pr/*' ||
  die "fetching the PR branches from $NOSTR_REPO failed"

while read -r ref; do
  [ -n "$ref" ] || continue
  branch=${ref#refs/}
  shown=$(tr -d '\000-\037\177' <<< "$branch")
  if ! [[ $branch =~ ^pr/(.+)\(([0-9a-f]{8})\)$ ]]; then
    echo "skip   $shown: not pr/<name>(<id>)" >&2
    continue
  fi
  short=${BASH_REMATCH[2]}
  keep[$short]=1
  # The name is the contributor's: keep only what is safe in a ref.
  name=$(tr -c 'A-Za-z0-9._-' '-' <<< "${BASH_REMATCH[1]}" |
    sed 's/\.\.*/./g; s/-*$//; s/^[-.]*//; s/\.lock$//; s/[.-]*$//' | cut -c1-60)
  target=ngit/${name:-pr}-$short
  if ! git check-ref-format "refs/heads/$target"; then
    echo "skip   $shown: no valid branch name for it" >&2
    continue
  fi

  git fetch -q "$tmp/pr.git" "+$ref:refs/ngit/${target#ngit/}"
  sha=$(git rev-parse "refs/ngit/${target#ngit/}")
  note=""
  git diff --quiet "$BASE...$sha" -- .github 2> /dev/null ||
    note="  ** changes .github/: read it before opening a PR **"
  if [ "$dry" = 1 ]; then
    echo "would  $target = ${sha:0:12}  ${subject[$short]:-}$note"
  else
    git push -q --force "$fork" "$sha:refs/heads/$target"
    echo "pushed $target = ${sha:0:12}  ${subject[$short]:-}$note"
  fi
done < <(git -C "$tmp/pr.git" for-each-ref --format='%(refname)' refs/pr/)

if [ "$prune" = 1 ]; then
  branches=$(git ls-remote "$fork" 'refs/heads/ngit/*') || die "cannot list $fork"
  while read -r _ ref; do
    [ -n "${ref:-}" ] || continue
    b=${ref#refs/heads/}
    [[ $b =~ -([0-9a-f]{8})$ ]] || continue
    [ -z "${keep[${BASH_REMATCH[1]}]:-}" ] || continue
    if [ "$dry" = 1 ]; then
      echo "would  delete $b (its PR is no longer open)"
    else
      git push -q "$fork" ":refs/heads/$b"
      git update-ref -d "refs/ngit/${b#ngit/}" 2> /dev/null || true
      echo "pruned $b"
    fi
  done <<< "$branches"
fi
