#!/usr/bin/env bash
# check-images.sh — the release's images in DIR (build-images.sh), before they are
# published:
#   1. each is what it says: platforms, labels, licenses, version, the license server,
#      this repository's code inside (release_checks.py inspect);
#   2. each starts, on both platforms: Scout without configuration gets as far as its own
#      complaint about that, nginx accepts its configuration;
#   3. Trivy finds no critical vulnerability that has a fix, in them and in the other
#      images the hub's chart runs (DIR/third-party-images.txt). Exceptions, each with its
#      reason: build/docker/trivyignore.yaml. DIR/trivy keeps the reports, HIGH included.
#
#   check-images.sh VERSION DIR [scout|frontend|third-party]…    all without a name
# Needs trivy, and for the images of ours docker (with emulation of the other platform),
# regctl and python3.
set -euo pipefail

usage="usage: check-images.sh VERSION DIR [scout|frontend|third-party]…"
version="${1:?$usage}"
dir="${2:?$usage}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
shift 2
[ "$#" -gt 0 ] || set -- scout frontend third-party
components=() third_party=""
for name in "$@"; do
  case "$name" in
    scout | frontend) components+=("$name") ;;
    third-party) third_party="$dir/third-party-images.txt" ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
done
# A list that is empty or not there would pass as one without a finding.
[ -z "$third_party" ] || [ -s "$third_party" ] || { echo "error: no images in $third_party" >&2; exit 1; }
platforms=(linux/amd64 linux/arm64)
failed=0

for component in ${components[@]+"${components[@]}"}; do
  python3 "$here/release_checks.py" inspect "$component" --dir "$dir" --version "$version" \
    --revision "$(git -C "$root" rev-parse HEAD)" --platforms "$(IFS=,; echo "${platforms[*]}")" || failed=1
done
# An image that is not what it says is not run.
[ "$failed" = 0 ] || exit 1

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
started() { echo "   ✓ $1 starts"; }
refused() { echo "   ✗ $1 does not start:"; tail -n 20 "$work/output" | awk '{ print "      " $0 }'; failed=1; }
mkdir -p "$dir/trivy"
scan() { # name platform trivy-arguments…
  local report="$dir/trivy/$1-${2//\//-}.txt" label="$1 $2" platform="$2" code=0
  shift 2
  trivy image --platform "$platform" --quiet --scanners vuln --ignorefile "$root/build/docker/trivyignore.yaml" \
    --severity HIGH,CRITICAL --output "$report" "$@"
  # 3, because Trivy ends with 1 when it fails itself.
  trivy image --platform "$platform" --quiet --scanners vuln --ignorefile "$root/build/docker/trivyignore.yaml" \
    --severity CRITICAL --ignore-unfixed --exit-code 3 "$@" || code=$?
  case "$code" in
    0) echo "   ✓ Trivy finds no critical vulnerability with a fix in $label" ;;
    3) echo "   ✗ $label has critical vulnerabilities with a fix"; failed=1 ;;
    *) echo "   ✗ Trivy failed on $label ($code)"; failed=1 ;;
  esac
}
for platform in "${platforms[@]}"; do
  for component in ${components[@]+"${components[@]}"}; do
    image="vorpilot-check/$component:$version"
    regctl image export --platform "$platform" --name "$image" "ocidir://$dir/$component:$version" "$work/image.tar"
    docker load --quiet --input "$work/image.tar" >/dev/null
    if [ "$component" = scout ]; then
      # With licensing on: without it Scout would start and serve.
      code=0
      timeout 60 docker run --rm --network none --platform "$platform" -e SCOUT_LICENSING_REQUIRED=true "$image" \
        >"$work/output" 2>&1 || code=$?
      if [ "$code" = 1 ] && grep -q 'Failed to create application: invalid OIDC' "$work/output"; then
        started "scout $platform"
      else
        refused "scout $platform (exit $code)"
      fi
    elif docker run --rm --network none --platform "$platform" "$image" nginx -t >"$work/output" 2>&1; then
      started "frontend $platform"
    else
      refused "frontend $platform"
    fi
    docker image rm --force "$image" >/dev/null
    # The exported image, of this platform alone: in a layout of several Trivy reads the
    # first one, whatever --platform says.
    scan "$component" "$platform" --input "$work/image.tar"
  done
  [ -n "$third_party" ] || continue
  while read -r reference; do
    name="${reference%%[:@]*}"
    # The registry's image, never one of the same name in the local Docker.
    scan "${name##*/}" "$platform" --image-src remote "$reference"
  done <"$third_party"
done

[ "$failed" = 0 ] || { echo "Nothing may be published from $dir." >&2; exit 1; }
