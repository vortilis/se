#!/usr/bin/env bash
# publish.sh — ships the checked images and charts of a release (DIR) to the registry,
# exactly as they are: the digest there is the digest that was checked.
#
# A published version is never overwritten. Where the version is there already, it has to
# be this very image or package, and the run goes on: what an earlier attempt did is
# kept, what it did not is done. Only the registry's own "not found" counts as absent;
# any other answer stops the run.
#
# latest of the images moves to this version unless a newer one holds it. Charts have no
# latest: Helm looks for the newest version itself.
#
#   publish.sh VERSION DIR REGISTRY [IDENTITY]
# IDENTITY, the workflow's own URL, is what cosign signs as, keyless; without it nothing
# is signed. A signature goes into a public log with the repository's name, so a private
# repository gives none.
#
# Needs regctl and helm logged in to the registry, cosign and python3. Writes
# DIR/images.txt, every image and chart by digest, the third-party images included, and
# DIR/digests.env, NAME=digest for the attestations.
set -euo pipefail

usage="usage: publish.sh VERSION DIR REGISTRY [IDENTITY]"
version="${1:?$usage}"
dir="${2:?$usage}"
registry="${3:?$usage}"
identity="${4:-}"
here="$(cd "$(dirname "$0")" && pwd)"
checks() { python3 "$here/release_checks.py" "$@"; }
die() { echo "error: $*" >&2; exit 1; }

# Everything is there before the first push, and of the commit that is checked out.
images="$(checks check-publishable --dir "$dir" --version "$version" --revision "$(git -C "$here" rev-parse HEAD)")"
[ -s "$dir/third-party-images.txt" ] || die "$dir/third-party-images.txt is missing"
charts=(vorpilot-server vorpilot-agent vorpilot-rbac-bootstrap vorpilot-crds)
for chart in "${charts[@]}"; do
  checks check-chart --package "$dir/charts/$chart-$version.tgz" --name "$chart" --version "$version"
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
regctl() { command regctl --verbosity error "$@"; }

# GHCR now and then refuses a write it should take ("unknown blob" for a layer it was
# just sent). Every write here is safe to repeat; what is read back afterwards decides.
retry() {
  local attempt
  for attempt in 1 2 3; do
    "$@" </dev/null && return 0
    [ "$attempt" -lt 3 ] || die "$1 ${2:-} failed three times"
    echo "   ! $1 ${2:-} failed (attempt $attempt of 3), trying again" >&2
    sleep $((attempt * ${RETRY_PAUSE:-20}))
  done
}

# Sets digest: of the reference, or empty when the registry says there is none.
remote_digest() {
  if digest="$(regctl image digest "$1" 2>"$work/error")"; then return; fi
  digest=""
  grep -qiE 'not found|manifest.unknown|name.unknown' "$work/error" ||
    die "cannot tell whether $1 exists: $(cat "$work/error")"
}

verify() {
  cosign verify --certificate-identity "$identity" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$1" >"$work/verify" 2>&1 </dev/null
}

sign() { # pinned-reference
  [ -n "$identity" ] || { echo "   - $1 is not signed"; return; }
  if verify "$1"; then echo "   = $1 is signed already"; return; fi
  retry cosign sign --yes "$1"
  verify "$1" || { cat "$work/verify" >&2; die "the signature of $1 does not verify"; }
  echo "   ✓ $1 signed"
}

published() { # reference digest output-name
  echo "$1@$2" >>"$work/images.txt"
  echo "$3=$2" >>"$work/digests.env"
}

while read -r component built platforms; do
  name="$registry/vorpilot-$component"
  remote_digest "$name:$version"
  if [ -z "$digest" ]; then
    retry regctl image copy "ocidir://$dir/$component:$version" "$name:$version" >/dev/null
    remote_digest "$name:$version"
    echo "   ↑ $name:$version"
  fi
  [ "$digest" = "$built" ] ||
    die "$name:$version is ${digest:-nowhere}, this release's is $built: a published version is never overwritten"
  # The image of each platform too: a node may name either.
  for part in $platforms "$built"; do sign "$name@$part"; done

  remote_digest "$name:latest"
  current=""
  if [ -n "$digest" ]; then
    current="$(regctl manifest get "$name:latest" --format '{{index .Annotations "org.opencontainers.image.version"}}')"
    [[ "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "$name:latest does not say its version (${current:-nothing})"
  fi
  if [ "$current" != "$version" ] && [ "$(printf '%s\n%s\n' "$current" "$version" | sort -V | tail -n 1)" = "$version" ]; then
    retry regctl image copy "$name@$built" "$name:latest" >/dev/null
    echo "   → $name:latest is $version now (was ${current:-nothing})"
  fi
  published "$name:$version" "$built" "$component"
done <<<"$images"

for chart in "${charts[@]}"; do
  package="$dir/charts/$chart-$version.tgz"
  reference="$registry/charts/$chart:$version"
  remote_digest "$reference"
  if [ -z "$digest" ]; then
    retry helm push "$package" "oci://$registry/charts" >/dev/null
    remote_digest "$reference"
    echo "   ↑ $reference"
  fi
  [ -n "$digest" ] || die "$reference is not there after the push"
  # The package is the chart's only layer.
  held="$(regctl manifest get "$reference" --format '{{range .Layers}}{{.Digest}}{{end}}')"
  [ "$held" = "$(checks file-digest --file "$package")" ] ||
    die "$reference holds another package: a published version is never overwritten"
  sign "$registry/charts/$chart@$digest"
  published "$reference" "$digest" "$chart"
done

cat "$dir/third-party-images.txt" >>"$work/images.txt"
cp "$work/images.txt" "$work/digests.env" "$dir/"
