#!/usr/bin/env bash
# checked-run.sh VERSION — the run that built and checked this commit already, on its
# branch release/vVERSION: its id on stdout, for the tag to publish what that run made.
# Nothing when there is no such run with all it made still kept and not older than a day,
# or when GitHub does not say: then the tag's own run builds and checks.
# Environment: GH_TOKEN (actions: read), GITHUB_REPOSITORY, GITHUB_SHA.
set -euo pipefail

version="${1:?usage: checked-run.sh VERSION}"
here="$(cd "$(dirname "$0")" && pwd)"
checks() { python3 "$here/release_checks.py" "$@"; }
repository="repos/${GITHUB_REPOSITORY:?}"
branch="release/v$version"
none() { echo "::notice::$1: this run builds and checks for itself" >&2; exit 0; }

runs="$(gh api "$repository/actions/workflows/release.yml/runs?branch=$branch&event=push&head_sha=${GITHUB_SHA:?}&status=success&per_page=100" |
  checks checked-runs --repository "$GITHUB_REPOSITORY" --branch "$branch" --commit "$GITHUB_SHA")" ||
  none "GitHub does not say what ran on $branch"
for run in $runs; do
  fresh="$(gh api "$repository/actions/runs/$run/artifacts?per_page=100" | checks fresh-artifacts)" ||
    none "GitHub does not say what run $run made"
  for name in release-charts release-scout release-frontend; do
    grep -qxF "$name" <<<"$fresh" || continue 2
  done
  echo "::notice::built and checked already: https://github.com/$GITHUB_REPOSITORY/actions/runs/$run" >&2
  echo "$run"
  exit 0
done
none "no run of $branch has built this commit within a day"
