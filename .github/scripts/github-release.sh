#!/usr/bin/env bash
# github-release.sh — the GitHub release of a version, in two steps with the attestations
# between them:
#
#   github-release.sh draft VERSION DIR    makes the draft with its files: the chart
#                                          packages, images.txt, the two scripts for
#                                          operators, the trial's compose.yaml and
#                                          checksums.txt over them
#   github-release.sh publish VERSION      publishes it, once every file is there
#
# Both may run again. A draft gets its files anew, a published release stays as it is.
# Only an answer of GitHub counts as "there is none": an error stops the run, or a second
# release of the same version could be made.
# Environment: GH_TOKEN, GITHUB_REPOSITORY.
set -euo pipefail

usage="usage: github-release.sh draft VERSION DIR | publish VERSION"
step="${1:?$usage}"
version="${2:?$usage}"
tag="v$version"
root="$(cd "$(dirname "$0")/../.." && pwd)"
repository="repos/${GITHUB_REPOSITORY:?}"
die() { echo "error: $*" >&2; exit 1; }
files=(add-direct-clusters.sh checksums.txt compose.yaml images.txt vorpilot-server.sh)
for chart in vorpilot-agent vorpilot-crds vorpilot-rbac-bootstrap vorpilot-server; do files+=("$chart-$version.tgz"); done

releases="$(gh api --paginate "$repository/releases?per_page=100" --jq '.[] | "\(.id) \(.tag_name) \(.draft)"')"
found="$(awk -v tag="$tag" '$2 == tag { print $1, $3 }' <<<"$releases")"
[ "$(grep -c . <<<"$found" || true)" -le 1 ] || die "there are several releases of $tag: delete the wrong ones by hand"
read -r id draft <<<"$found" || true

case "$step" in
  draft)
    dir="${3:?$usage}"
    if [ "$draft" = false ]; then echo "$tag is published already: it stays as it is"; exit 0; fi
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    cp "$dir"/charts/*.tgz "$dir/images.txt" "$root/deploy/add-direct-clusters.sh" "$root/deploy/trial/compose.yaml" "$work"
    # It installs the chart of the release it came with: its line VERSION says which.
    awk -v version="$version" '
      $0 == "VERSION=\"0.0.0-dev\"" { $0 = "VERSION=\"" version "\""; stamped++ }
      { print }
      END { exit stamped != 1 }
    ' "$root/vorpilot-server.sh" >"$work/vorpilot-server.sh" || die "vorpilot-server.sh has no line VERSION=\"0.0.0-dev\""
    cd "$work"
    sha256sum -- * >checksums.txt
    [ "$(printf '%s\n' * | LC_ALL=C sort)" = "$(printf '%s\n' "${files[@]}" | LC_ALL=C sort)" ] ||
      die "the release would have the files $(echo *), expected ${files[*]}"
    if [ -z "$id" ]; then
      read -r core _ <"$root/core.version"
      gh release create "$tag" --repo "$GITHUB_REPOSITORY" --verify-tag --draft --title "VorPilot Server $version" --notes "\
VorPilot Server $version, built from this tag with the open core $core.

- Install and upgrade: https://github.com/vortilis/se/blob/$tag/docs/server.md
- What is new: https://vortilis.com/changelog
- images.txt lists every image and chart by digest, the third-party images included." -- "${files[@]}"
    else
      gh release upload "$tag" --repo "$GITHUB_REPOSITORY" --clobber -- "${files[@]}"
    fi
    ;;
  publish)
    [ -n "$id" ] || die "there is no release of $tag"
    if [ "$draft" = false ]; then echo "$tag is published already"; exit 0; fi
    there="$(gh api "$repository/releases/$id" --jq '.assets[] | select(.state == "uploaded") | .name')"
    [ "$(LC_ALL=C sort <<<"$there")" = "$(printf '%s\n' "${files[@]}" | LC_ALL=C sort)" ] ||
      die "the draft of $tag has the files $(echo $there), expected ${files[*]}: rerun the job publish"
    # The Latest mark goes to the highest version, whichever comes out last.
    highest="$({ awk '$3 == "false" && $2 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ { print $2 }' <<<"$releases"; echo "$tag"; } | sort -V | tail -n 1)"
    latest=false
    [ "$highest" != "$tag" ] || latest=true
    gh api --method PATCH "$repository/releases/$id" -F draft=false -f "make_latest=$latest" --jq .html_url
    ;;
  *) die "$usage" ;;
esac
