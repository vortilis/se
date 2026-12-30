#!/usr/bin/env bash
# images.sh — builds the images of VorPilot Server from source:
#
#   vorpilot-scout      the backend (build/docker/Dockerfile.scout)
#   vorpilot-frontend   the web UI (build/docker/Dockerfile.web)
#
# This repository is an extension of the open core, github.com/vortilis/vorpilot.
# core.version names the core's release and commit it is built with, and Docker
# fetches that commit itself: Docker with buildx and git are all it takes.
#
#   build/images.sh                          both images, for this machine
#   build/images.sh --version 1.2.3 --tag 1.2.3
#   build/images.sh --core ../vorpilot       with a local core instead
#
# What follows -- goes to docker buildx build, for each image as it is:
#   build/images.sh scout -- --platform linux/amd64
#
# Docker reuses what it built before, the Alpine packages of the day included. For
# images to be published: -- --pull --no-cache-filter runtime
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: build/images.sh [scout|frontend|all] [--version VERSION] [--tag TAG]
         [--prefix PREFIX] [--core DIR] [--build-env production|staging]
         [-- DOCKER-BUILDX-ARGUMENTS]

  --version    the version the images say they are (default: dev)
  --tag        the images' tag (default: the version)
  --prefix     what comes before scout and frontend in the images' names
               (default: vorpilot-)
  --core       a directory with the open core's source instead of the commit
               core.version names. Of a git checkout, the files git knows and the
               new ones it does not ignore
  --build-env  staging: talk to the staging license server (default: production)

The images are loaded into Docker; an --output or --push after -- changes that.
EOF
}

die() { echo "error: $*" >&2; exit 2; }

# The commit of a checkout, marked when its files are not that commit's.
commit_of() {
  local commit changes
  commit="$(git -C "$1" rev-parse HEAD)" && changes="$(git -C "$1" status --porcelain)" || return 1
  echo "$commit${changes:+-dirty}"
}

target="" version=dev tag="" prefix=vorpilot- core="" build_env=production
while [ "$#" -gt 0 ]; do
  case "$1" in
    scout | frontend | all)
      [ -z "$target" ] || die "one of scout, frontend and all, not two"
      target="$1"; shift; continue ;;
    -h | --help) usage; exit 0 ;;
    --) shift; break ;;
  esac
  [ "$#" -ge 2 ] || { usage >&2; die "unknown argument or missing value: $1"; }
  case "$1" in
    --version) version="$2" ;;
    --tag) tag="$2" ;;
    --prefix) prefix="$2" ;;
    --core) core="$2" ;;
    --build-env) build_env="$2" ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
  shift 2
done
tag="${tag:-$version}"
case "$build_env" in production | staging) ;; *) die "--build-env is production or staging" ;; esac
docker buildx version >/dev/null 2>&1 || die "docker with buildx is needed"

work=""
trap '[ -z "$work" ] || rm -rf "$work"' EXIT
# What the images are made of, as labels. A directory without .git says nothing of it.
labels=(--label "org.opencontainers.image.version=$version")
if [ -e "$root/.git" ]; then
  revision="$(commit_of "$root")"
  labels+=(--label "org.opencontainers.image.revision=$revision")
fi
if [ -z "$core" ]; then
  read -r core_tag core_commit < "$root/core.version" || [ -n "$core_commit" ]
  [[ "$core_commit" =~ ^[0-9a-f]{40}$ ]] || die "core.version names no commit"
  core="https://github.com/vortilis/vorpilot.git#$core_commit"
  core_name="$core_tag $core_commit"
else
  [ -f "$core/go.mod" ] || die "$core is not the open core's source"
  core="$(cd "$core" && pwd)"
  core_name=""
  if [ -e "$core/.git" ]; then
    core_name="$(commit_of "$core")"
    # A checkout carries more than source: dependencies, local builds, this very
    # repository laid in for development.
    work="$(mktemp -d)"
    (cd "$core" && git ls-files -z --cached --others --exclude-standard |
      while IFS= read -r -d '' file; do [ ! -e "$file" ] || printf '%s\0' "$file"; done |
      tar --null -cf - -T -) | tar -xf - -C "$work"
    core="$work"
  fi
  # Another copy of the extension there would mix with this one.
  for place in internal/enterprise frontend/src/enterprise; do
    [ ! -e "$core/$place" ] && [ ! -L "$core/$place" ] || die "the core at $core already has an extension: $place"
  done
fi
echo "core: ${core_name:-$core}"
[ -z "$core_name" ] || labels+=(--label "com.vortilis.vorpilot.core=$core_name")

output=(--load)
for argument in "$@"; do
  case "$argument" in --output | --output=* | -o* | --push | --push=* | --load) output=() ;; esac
done

build() { # name dockerfile arguments…
  local name="$1" dockerfile="$2"
  shift 2
  echo "== $prefix$name:$tag"
  docker buildx build -f "$root/build/docker/$dockerfile" --build-context "core=$core" \
    --build-arg "VERSION=$version" --build-arg "BUILD_ENV=$build_env" \
    "${labels[@]}" -t "$prefix$name:$tag" ${output[@]+"${output[@]}"} "$@" "$root"
}

if [ "$target" != frontend ]; then build scout Dockerfile.scout "$@"; fi
if [ "$target" != scout ]; then build frontend Dockerfile.web "$@"; fi
