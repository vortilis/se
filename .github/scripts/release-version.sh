#!/usr/bin/env bash
# release-version.sh — X.Y.Z of the branch release/vX.Y.Z or the tag vX.Y.Z that started
# the workflow, on stdout. Refuses a tag that is not on main, and a core.version whose
# commit is not that release of the open core on GitHub.
# Environment: GITHUB_REF_NAME, GITHUB_REF_TYPE, GITHUB_SHA; the checkout knows origin/main.
set -euo pipefail

cd "$(dirname "$0")/../.."
die() { echo "error: $*" >&2; exit 1; }

version="${GITHUB_REF_NAME#release/}"
version="${version#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "$GITHUB_REF_NAME names no version X.Y.Z"
if [ "$GITHUB_REF_TYPE" = tag ]; then
  git merge-base --is-ancestor "$GITHUB_SHA" origin/main || die "$GITHUB_REF_NAME is not on main: releases are tagged on main"
fi

read -r tag commit <core.version
refs="$(git ls-remote https://github.com/vortilis/vorpilot.git "refs/tags/$tag" "refs/tags/$tag^{}")"
# Of an annotated tag the second line, ^{}, is its commit.
released="$(awk 'END { print $1 }' <<<"$refs")"
[ -n "$released" ] && [ "$released" = "$commit" ] ||
  die "core.version says $tag is $commit, the core's $tag is ${released:-not there}"
echo "VorPilot Server $version with the core $tag ($commit)" >&2
echo "$version"
