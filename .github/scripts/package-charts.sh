#!/usr/bin/env bash
# package-charts.sh — the release's Helm charts, packaged into DIR/charts and checked,
# and the third-party images the hub's chart runs, by digest: DIR/third-party-images.txt.
#
# In the source tree the charts are 0.0.0-dev. A packaged chart, the subcharts bundled in
# it included, has the release's version, and an empty image tag means the chart's
# appVersion: a chart of X runs the images of X. Each carries this repository's LICENSE
# and NOTICE; the installation guide, docs/server.md, is the hub chart's README.md.
#
#   package-charts.sh VERSION DIR
# Needs helm, docker with buildx and python3.
set -euo pipefail

version="${1:?usage: package-charts.sh VERSION DIR}"
dir="${2:?usage: package-charts.sh VERSION DIR}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
checks() { python3 "$here/release_checks.py" "$@"; }
charts=(vorpilot-server vorpilot-agent vorpilot-rbac-bootstrap vorpilot-crds)

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
rm -rf "$dir/charts"
mkdir -p "$dir/charts"

# Side by side before any is packaged: the hub's chart links a file of vorpilot-crds,
# and the agent's bundles vorpilot-rbac-bootstrap, stamped as the rest.
for chart in "${charts[@]}"; do
  cp -R "$root/deploy/charts/$chart" "$work/$chart"
  cp "$root/LICENSE" "$root/NOTICE" "$work/$chart/"
  checks yaml-set --file "$work/$chart/Chart.yaml" --set "version=$version" --set "appVersion=$version"
done
cp "$root/docs/server.md" "$work/vorpilot-server/README.md"
rm -rf "$work/vorpilot-agent/charts" "$work/vorpilot-agent/Chart.lock"
helm dependency build "$work/vorpilot-agent" >/dev/null

checks third-party --values "$root/deploy/charts/vorpilot-server/values.yaml" >"$work/third-party"

# What a chart asks for before it renders; any values show its images.
ca="$(printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n' | base64 | tr -d '\n')"
for chart in "${charts[@]}"; do
  package="$dir/charts/$chart-$version.tgz"
  helm package "$work/$chart" --destination "$dir/charts" >/dev/null
  checks check-chart --package "$package" --name "$chart" --version "$version"
  values=() images=()
  case "$chart" in
    vorpilot-server)
      values=(--set-string scout.config.adminGroups=admins --set-string idp.dex.clientId=example
        --set-string oauth2Proxy.existingSecret=example)
      images=(vorpilot-scout vorpilot-frontend) ;;
    vorpilot-agent)
      values=(--set-string gateway.host=control.example.com --set-string gateway.tunnelHost=tunnel.example.com
        --set-string "gateway.caBundleBase64=$ca" --set-string enrollment.token=example)
      images=(vorpilot-scout) ;;
  esac
  helm lint "$package" ${values[@]+"${values[@]}"} >"$work/lint" 2>&1 || { cat "$work/lint" >&2; exit 1; }
  helm template "$chart" "$package" ${values[@]+"${values[@]}"} >"$work/$chart.yaml"
  checks check-rendered --manifest "$work/$chart.yaml" --registry ghcr.io/vortilis --version "$version" \
    --third-party "$work/third-party" ${images[@]+"${images[@]}"}
done

while read -r reference; do
  case "$reference" in
    *@sha256:*) echo "$reference" ;;
    *)
      digest="$(docker buildx imagetools inspect "$reference" --format '{{.Manifest.Digest}}')"
      [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "error: no digest of $reference: $digest" >&2; exit 1; }
      echo "$reference@$digest" ;;
  esac
done <"$work/third-party" >"$dir/third-party-images.txt"
