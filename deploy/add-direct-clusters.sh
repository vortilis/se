#!/usr/bin/env bash
# add-direct-clusters.sh — adds clusters of your kubeconfig to a VorPilot Server
# hub as direct clusters, lists and removes them.
#
# A direct cluster is one the hub reaches over the network with a ServiceAccount
# token. Agents ("Connect a cluster" in the hub) are the safer way: the cluster
# connects out, and the hub keeps no long-lived credentials for it. Use this for
# a cluster where an agent is not an option.
#
#   add-direct-clusters.sh [options] CONTEXT...           add or update clusters
#   add-direct-clusters.sh [options] --remove CONTEXT...  take them out of the hub
#   add-direct-clusters.sh [options] --list               list the hub's direct clusters
#
# For each CONTEXT, with that context's (cluster-admin) credentials, it:
#   1. installs or upgrades the Helm release vorpilot-rbac-bootstrap (--release)
#      in kube-system: the ServiceAccount scout-impersonator (--service-account),
#      allowed to impersonate users and groups and to read what the hub's
#      background work needs, with a long-lived token; group bindings only
#      from --values;
#   2. adds a context named CONTEXT with that token and the cluster's address to
#      the hub's Secret scout-kubeconfig;
#   3. restarts the hub's Scout, port-forward runtime and kubectl proxy, which
#      read their clusters when they start: until then a removed cluster still
#      answers.
# Users then work on the cluster with their own groups (the hub's prefix,
# vorpilot: by default): bind them with --values or your own RoleBindings.
#
# Options:
#   --context NAME      the kubectl context of the hub's cluster (default: the current one)
#   -n, --namespace NS  the hub's namespace (default: vorp-system)
#   --secret NAME       the hub's kubeconfig Secret (default: scout-kubeconfig)
#   --values FILE       values for vorpilot-rbac-bootstrap on every CONTEXT: group
#                       bindings, the group prefix, narrower reads (see the chart's values)
#   --version VERSION   the chart version (default: the hub's own version)
#   --chart REF         the chart (default: oci://ghcr.io/vortilis/charts/vorpilot-rbac-bootstrap)
#   --server URL        the API server address as the hub's pods reach it, if not the
#                       context's own (one CONTEXT only; https://kubernetes.default.svc
#                       for the hub's own cluster)
#   --release NAME      the release on each CONTEXT (default: vorpilot-rbac-bootstrap)
#   --service-account NAME
#                       the hub's identity there (default: scout-impersonator)
#                       A second hub that reaches a cluster the first one reaches
#                       directly takes its own pair of names, for example
#                       --release vorpilot-rbac-bootstrap-b --service-account scout-impersonator-b:
#                       with the defaults it would take over the first hub's release
#                       and bindings. The script refuses a release that holds
#                       another ServiceAccount.
#   --yes               do not ask before installing (needed without a terminal)
#   -h, --help
#
# Removing a cluster only takes it out of the hub; the release
# vorpilot-rbac-bootstrap stays on that cluster until you uninstall it.
# Needs kubectl, helm, gzip and base64.
set -euo pipefail

hub_context=""
namespace="vorp-system"
secret="scout-kubeconfig"
values=""
version=""
chart="oci://ghcr.io/vortilis/charts/vorpilot-rbac-bootstrap"
server_override=""
assume_yes=false
mode="add"
contexts=()
release="vorpilot-rbac-bootstrap"
sa_namespace="kube-system"
sa_name="scout-impersonator"

usage() {
  sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed -E 's/^# ?//'
}

die() {
  echo "error: $*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --context) hub_context="${2:?--context needs a value}"; shift 2 ;;
    -n | --namespace) namespace="${2:?--namespace needs a value}"; shift 2 ;;
    --secret) secret="${2:?--secret needs a value}"; shift 2 ;;
    --values) values="${2:?--values needs a value}"; shift 2 ;;
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --chart) chart="${2:?--chart needs a value}"; shift 2 ;;
    --server) server_override="${2:?--server needs a value}"; shift 2 ;;
    --release) release="${2:?--release needs a value}"; shift 2 ;;
    --service-account) sa_name="${2:?--service-account needs a value}"; shift 2 ;;
    --yes) assume_yes=true; shift ;;
    --remove) mode="remove"; shift ;;
    --list) mode="list"; shift ;;
    -h | --help) usage; exit 0 ;;
    --) shift; contexts+=("$@"); break ;;
    -*) die "unknown option $1 (see --help)" ;;
    *) contexts+=("$1"); shift ;;
  esac
done

case "$mode" in
  list) [ ${#contexts[@]} -eq 0 ] || die "--list takes no contexts" ;;
  *) [ ${#contexts[@]} -gt 0 ] || die "name the contexts (see --help)" ;;
esac
if [ "$mode" != add ] && { [ -n "$values" ] || [ -n "$server_override" ] || [ -n "$version" ]; }; then
  die "--values, --server and --version are for adding clusters"
fi
[ -z "$server_override" ] || [ ${#contexts[@]} -eq 1 ] || die "--server goes with one context"
# Helm release names and ServiceAccount names: lowercase DNS labels (the token
# Secret adds "-token" to the ServiceAccount's).
[[ "$release" =~ ^[a-z0-9]([-a-z0-9]{0,51}[a-z0-9])?$ ]] || die "--release: $release is not a release name (lowercase letters, digits, '-', at most 53)"
[[ "$sa_name" =~ ^[a-z0-9]([-a-z0-9]{0,55}[a-z0-9])?$ ]] || die "--service-account: $sa_name is not a name (lowercase letters, digits, '-', at most 57)"
[ -z "$values" ] || [ -f "$values" ] || die "--values: no file $values"

tools=(kubectl gzip base64)
[ "$mode" != add ] || tools+=(helm)
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null || die "$tool is not on PATH"
done

if [ -z "$hub_context" ]; then
  hub_context="$(kubectl config current-context 2>/dev/null)" || die "no current context: pass --context"
fi
hub() { kubectl --context "$hub_context" -n "$namespace" "$@"; }

umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

kubeconfig_of() {
  local file="$1"
  shift
  KUBECONFIG="$file" kubectl config "$@"
}

has_context() {
  local names
  names="$(kubeconfig_of "$1" get-contexts -o name)"
  printf '%s\n' "$names" | grep -qxF -- "$2"
}

field() { kubeconfig_of "$1" view --raw -o "jsonpath={$2}"; }

# The hub must be there: a Server hub runs Scout and its port-forward runtime.
[ -n "$(hub get deployment scout --ignore-not-found -o name)" ] ||
  die "no VorPilot Server hub (deployment/scout) in namespace $namespace of context $hub_context"

# The hub's clusters as they are now.
current="$work/current"
if [ -n "$(hub get secret "$secret" --ignore-not-found -o name)" ]; then
  data="$(hub get secret "$secret" -o 'jsonpath={.data.kubeconfig\.gz}')"
  [ -n "$data" ] || die "Secret $namespace/$secret has no key kubeconfig.gz"
  printf '%s' "$data" | base64 --decode | gzip -dc >"$current" ||
    die "Secret $namespace/$secret: kubeconfig.gz is not a gzip-compressed kubeconfig"
else
  printf 'apiVersion: v1\nkind: Config\nclusters: []\nusers: []\ncontexts: []\n' >"$current"
fi

if [ "$mode" = list ]; then
  names="$(kubeconfig_of "$current" get-contexts -o name)"
  [ -n "$names" ] || { echo "No direct clusters in $namespace/$secret."; exit 0; }
  while IFS= read -r name; do
    printf '%-30s %s\n' "$name" "$(field "$current" ".clusters[?(@.name==\"$name\")].cluster.server")"
  done <<<"$names"
  exit 0
fi

forget() {
  kubeconfig_of "$current" delete-context "$1" >/dev/null 2>&1 || true
  kubeconfig_of "$current" delete-cluster "$1" >/dev/null 2>&1 || true
  kubeconfig_of "$current" delete-user "$1" >/dev/null 2>&1 || true
  ! has_context "$current" "$1" || die "could not remove $1 from the hub's kubeconfig"
}

# Writes the Secret and restarts what reads it.
publish() {
  gzip -9c "$1" >"$work/kubeconfig.gz"
  local size
  size="$(wc -c <"$work/kubeconfig.gz" | tr -d ' ')"
  [ "$size" -le 700000 ] || die "the compressed kubeconfig is $size bytes: too large for a Secret"
  # Server-side apply: a client-side apply would keep a second copy of the
  # credentials in the last-applied annotation.
  kubectl create secret generic "$secret" -n "$namespace" --from-file="kubeconfig.gz=$work/kubeconfig.gz" \
    --dry-run=client -o yaml | hub apply --server-side --force-conflicts --field-manager=add-direct-clusters -f - >/dev/null
  echo "Secret $namespace/$secret holds: $(kubeconfig_of "$1" get-contexts -o name | tr '\n' ' ')"
  # Every Deployment of the chart that mounts the Secret; the last two may be off.
  local restart=(deployment/scout) name
  for name in scout-pf scout-kube-proxy; do
    [ -z "$(hub get deployment "$name" --ignore-not-found -o name)" ] || restart+=("deployment/$name")
  done
  hub rollout restart "${restart[@]}" >/dev/null
  printf 'The hub restarts to read its clusters: kubectl --context %q -n %q rollout status deployment/scout\n' \
    "$hub_context" "$namespace"
}

if [ "$mode" = remove ]; then
  removed=0
  for ctx in "${contexts[@]}"; do
    if has_context "$current" "$ctx"; then
      forget "$ctx"
      removed=$((removed + 1))
      echo "Removed $ctx. On that cluster: helm --kube-context $ctx -n $sa_namespace uninstall $release"
    else
      echo "warning: $ctx is not in $namespace/$secret" >&2
    fi
  done
  [ "$removed" -gt 0 ] || { echo "Nothing to remove."; exit 0; }
  publish "$current"
  exit 0
fi

# ── Adding ──

# The chart version the hub runs: its Scout image tag.
if [ -z "$version" ]; then
  image="$(hub get deployment scout -o 'jsonpath={.spec.template.spec.containers[?(@.name=="scout")].image}')"
  version="${image%@*}"
  version="${version##*:}"
  case "$version" in [0-9]*.[0-9]*.[0-9]*) ;; *) die "cannot tell the hub's version from its image $image: pass --version" ;; esac
fi

yaml_string() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '"%s"' "$value"
}

url_host() {
  printf '%s' "$1" | sed -E 's#^[A-Za-z]+://##; s#/.*$##; s#^[^@]*@##; s#:[0-9]+$##; s#^\[(.*)\]$#\1#' |
    tr '[:upper:]' '[:lower:]'
}

on_this_machine() {
  case "$(url_host "$1")" in
    localhost | 127.* | 0.0.0.0 | ::1 | :: | ::ffff:127.* | "") return 0 ;;
    *) return 1 ;;
  esac
}

# Every context is checked before anything is installed anywhere.
available="$(kubectl config get-contexts -o name)"
checked=()
releases=()
i=0
for ctx in "${contexts[@]}"; do
  case "$ctx" in *'"'* | *\\* | *$'\n'*) die "context name $ctx has a quote, backslash or newline" ;; esac
  printf '%s\n' "$available" | grep -qxF -- "$ctx" || die "context $ctx is not in your kubeconfig"
  for seen in ${checked[@]+"${checked[@]}"}; do
    [ "$seen" != "$ctx" ] || die "context $ctx is named twice"
  done
  checked+=("$ctx")
  i=$((i + 1))
  kubectl config view --raw --flatten --minify --context "$ctx" >"$work/src-$i"
  server="${server_override:-$(field "$work/src-$i" '.clusters[0].cluster.server')}"
  if on_this_machine "$server"; then
    die "context $ctx: its server ${server:-<none>} is on this machine — the hub runs in a pod, where that address is the pod itself; pass --server with an address the hub's pods reach"
  fi
  if [ -n "$(kubectl --context "$ctx" get deployments -A -l app.kubernetes.io/name=vorp-agent --ignore-not-found -o name 2>/dev/null)" ]; then
    die "context $ctx: the cluster runs a VorPilot agent — a cluster is connected to the hub one way, not both"
  fi
  # The release creates ClusterRoles, bindings and a token Secret: found out
  # here, not halfway through helm.
  if [ "$(kubectl --context "$ctx" auth can-i '*' '*' --all-namespaces 2>/dev/null)" != yes ]; then
    die "context $ctx: not cluster-admin on its cluster — use a context with cluster-admin permissions"
  fi
  # A cluster prepared before under another release name keeps it: its
  # cluster-wide objects belong to that release.
  ctx_release="$(kubectl --context "$ctx" -n "$sa_namespace" get serviceaccount "$sa_name" --ignore-not-found \
    -o 'jsonpath={.metadata.annotations.meta\.helm\.sh/release-name}')"
  ctx_release="${ctx_release:-$release}"
  # The release must not hold another hub's identity: upgrading it with this
  # ServiceAccount would take that hub's token and bindings away.
  holders="$(kubectl --context "$ctx" -n "$sa_namespace" get serviceaccounts \
    -o "jsonpath={range .items[?(@.metadata.annotations.meta\.helm\.sh/release-name==\"$ctx_release\")]}{.metadata.name}{\"\\n\"}{end}")"
  while IFS= read -r holder; do
    [ -z "$holder" ] || [ "$holder" = "$sa_name" ] ||
      die "context $ctx: release $ctx_release there holds ServiceAccount $holder, not $sa_name — another hub's? Pass --release and --service-account with names of this hub's own"
  done <<<"$holders"
  releases+=("$ctx_release")
done

cat >&2 <<EOF

For each of: ${contexts[*]}
  helm upgrade --install $release $chart --version $version
    --namespace $sa_namespace${values:+ -f $values}
(a cluster that has this chart under another release name keeps that release)
creates (or keeps) on that cluster:
  ServiceAccount $sa_namespace/$sa_name — may impersonate users and groups, reads the cluster
  Secret $sa_namespace/$sa_name-token — its long-lived token, which the hub gets
  group bindings: $([ -n "$values" ] && echo "those in $values" || echo "none (bind the users' groups yourself)")
then writes the hub's Secret $namespace/$secret and restarts the hub.

The token does not expire: it works until its Secret is deleted
(kubectl -n $sa_namespace delete secret $sa_name-token on that cluster).
Agents keep no such token on the hub: prefer "Connect a cluster" where you can.
EOF
if [ "$assume_yes" != true ]; then
  [ -t 0 ] || die "no terminal to ask: pass --yes"
  printf 'Type yes to go on: ' >&2
  answer=""
  read -r answer || true
  [ "$answer" = yes ] || die "nothing done: the answer was not yes"
fi

list="$current"
i=0
for ctx in "${contexts[@]}"; do
  i=$((i + 1))
  src="$work/src-$i"
  ctx_release="${releases[$((i - 1))]}"
  helm_args=(upgrade --install "$ctx_release" "$chart" --version "$version" --kube-context "$ctx"
             --namespace "$sa_namespace" --wait)
  [ -z "$values" ] || helm_args+=(-f "$values")
  # After --values: the token this script reads is this ServiceAccount's.
  helm_args+=(--set-string "serviceAccount.name=$sa_name")
  helm "${helm_args[@]}" >/dev/null || die "context $ctx: helm could not install $ctx_release"

  token="" ca=""
  for _ in $(seq 1 30); do
    token="$(kubectl --context "$ctx" -n "$sa_namespace" get secret "$sa_name-token" -o 'jsonpath={.data.token}' 2>/dev/null || true)"
    [ -z "$token" ] || break
    sleep 1
  done
  [ -n "$token" ] || die "context $ctx: the token Secret $sa_namespace/$sa_name-token was not filled in within 30 s"
  token="$(printf '%s' "$token" | base64 --decode)"
  ca="$(kubectl --context "$ctx" -n "$sa_namespace" get secret "$sa_name-token" -o 'jsonpath={.data.ca\.crt}')"

  server="${server_override:-$(field "$src" '.clusters[0].cluster.server')}"
  tls_name="$(field "$src" '.clusters[0].cluster.tls-server-name')"
  proxy="$(field "$src" '.clusters[0].cluster.proxy-url')"
  if has_context "$current" "$ctx"; then
    echo "Updating $ctx." >&2
    forget "$ctx"
  fi
  {
    printf 'apiVersion: v1\nkind: Config\nclusters:\n- name: %s\n  cluster:\n    server: %s\n' \
      "$(yaml_string "$ctx")" "$(yaml_string "$server")"
    printf '    certificate-authority-data: %s\n' "$(yaml_string "$ca")"
    [ -z "$tls_name" ] || printf '    tls-server-name: %s\n' "$(yaml_string "$tls_name")"
    [ -z "$proxy" ] || printf '    proxy-url: %s\n' "$(yaml_string "$proxy")"
    printf 'users:\n- name: %s\n  user:\n    token: %s\n' "$(yaml_string "$ctx")" "$(yaml_string "$token")"
    printf 'contexts:\n- name: %s\n  context:\n    cluster: %s\n    user: %s\n' \
      "$(yaml_string "$ctx")" "$(yaml_string "$ctx")" "$(yaml_string "$ctx")"
  } >"$work/new-$i"
  rm -f "$src"
  list="$list:$work/new-$i"
  echo "Prepared $ctx ($server)." >&2
done
merged="$work/merged"
KUBECONFIG="$list" kubectl config view --raw --flatten >"$merged"
publish "$merged"
