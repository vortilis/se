#!/usr/bin/env bash
# build-images.sh — the release's images, by build/images.sh, for both platforms: each
# an OCI layout in DIR with an SBOM and its provenance. Nothing is pushed: check-images.sh
# looks into these layouts and publish.sh ships exactly them.
#
#   build-images.sh VERSION DIR [scout|frontend]…    both without a name
set -euo pipefail

usage="usage: build-images.sh VERSION DIR [scout|frontend]…"
version="${1:?$usage}"
mkdir -p "${2:?$usage}"
out="$(cd "$2" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
shift 2
[ "$#" -gt 0 ] || set -- scout frontend

for component in "$@"; do
  case "$component" in
    scout) description="VorPilot Server backend" ;;
    frontend) description="VorPilot Server web UI" ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  # On the index too: that is what the registry's page of a package shows, and what
  # publish.sh reads the version of latest from.
  annotations=()
  for pair in "title=vorpilot-$component" "description=$description" "version=$version" \
    "revision=$(git -C "$root" rev-parse HEAD)" "source=https://github.com/vortilis/se" \
    "url=https://vortilis.com" "vendor=Vortilis" "licenses=Elastic-2.0 AND Apache-2.0"; do
    annotations+=(--annotation "index:org.opencontainers.image.$pair")
  done
  rm -rf "${out:?}/$component" "$out/$component.json"
  # runtime is always built anew: a layer made before would carry the Alpine packages of its
  # day. The other stages hold only what a lock or a digest names. Not --no-cache: it
  # empties the Dockerfiles' cache mounts too.
  "$root/build/images.sh" "$component" --version "$version" -- --pull --no-cache-filter runtime \
    --platform linux/amd64,linux/arm64 --provenance=mode=max "${annotations[@]}" \
    --sbom=generator=docker/buildkit-syft-scanner:stable-1@sha256:a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430 \
    --output "type=oci,tar=false,dest=$out/$component,name=vorpilot-$component:$version"
  python3 "$here/release_checks.py" record "$component" --dir "$out" --version "$version"
done
