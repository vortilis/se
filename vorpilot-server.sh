#!/bin/sh
# Prepares the installation of a VorPilot Server hub.
#
#   sh vorpilot-server.sh check                                # is the cluster ready for the hub?
#   sh vorpilot-server.sh init                                 # ask, and write vorpilot-values.yaml
#   sh vorpilot-server.sh check --values vorpilot-values.yaml  # is everything ready for these values?
#
# It changes nothing in the cluster: it only reads it, and has Helm render the
# chart without installing (--dry-run=server). Besides the cluster it contacts
# the identity provider you name and, through Helm, the registry of the charts.
# It never asks for a secret, and its values file holds none: init prints the
# commands that create them.
#
# The values file is yours: plain Helm values, for helm, Argo CD or Flux.
# The guide: https://github.com/vortilis/se/blob/main/docs/server.md
#
# Needs kubectl, helm 3.14 or later and curl. Plain POSIX sh: macOS, Linux, WSL.
# Everything runs inside main(), called on the last line: a file cut off half
# way runs nothing.
#
# For who changes it: bash 3.2, dash, busybox and zsh all run this. No `local`,
# no arrays, no [[. The chart's own rules are not repeated here:
# --dry-run=server tells them.

# The release this file belongs to, and the chart it installs; a release puts
# its version here. With 0.0.0-dev Helm takes the newest chart.
VERSION="0.0.0-dev"

GUIDE="https://github.com/vortilis/se/blob/main/docs/server.md"
TRAEFIK_GUIDE="https://github.com/vortilis/vorpilot/blob/main/deploy/docs/traefik.md"
DEFAULT_CHART="oci://ghcr.io/vortilis/charts/vorpilot-server"

# zsh splits words as sh does only when told to.
if [ -n "${ZSH_VERSION:-}" ]; then emulate sh; fi

say() { printf '%s\n' "$*"; }
# clean — what comes from the cluster or the network, without the control
# characters a terminal would act on.
clean() { tr -d '\001-\010\013-\037\177'; }
warn() { printf '%s\n' "$*" | clean >&2; }
# A wrong call, or no way to look: 2. What the cluster or the answers lack: 1.
die() { warn "error: $*"; exit 2; }
fail() { warn "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
  say "Prepares the installation of a VorPilot Server hub. Changes nothing in the cluster."
  say ""
  say "  sh vorpilot-server.sh check [--values FILE]   is the cluster ready, with FILE also for its values"
  say "  sh vorpilot-server.sh init                    write the values file; asks what the options leave out"
  say ""
  say "Options of both:"
  say "  --context NAME              kubectl context of the hub's cluster (the current one)"
  say "  --namespace NAME            the hub's namespace (vorpilot)"
  say "  --release NAME              the Helm release (vorpilot)"
  say "  --chart REF                 the chart: a reference, a directory or a .tgz"
  say "                              ($DEFAULT_CHART)"
  say "  --version X.Y.Z             the chart's version"
  say ""
  say "Options of init:"
  say "  --output FILE               the file to write (vorpilot-values.yaml); --force overwrites it"
  say "  --hostname NAME             the UI's DNS name"
  say "  --agents-hostname NAME      the agents' control endpoint (agents.<hostname>)"
  say "  --tunnel-hostname NAME      the agents' tunnel endpoint (tunnel.<hostname>)"
  say "  --registry-namespace NAME   where the hub keeps its agents' records (<namespace>-agents)"
  say "  --oidc-issuer URL           the identity provider"
  say "  --client-id ID              the hub's client there (vorpilot)"
  say "  --admin-groups A,B          the provider's groups of VorPilot admins"
  say "  --gateway-class NAME        when the cluster has several"
  say "  --gateway-namespace NAME    of the Envoy Gateway controller, when it is not found"
  say "  --cluster-issuer NAME       cert-manager ClusterIssuer of the UI's certificate"
  say "  --tls-secret NAME           your own certificate's Secret instead of a ClusterIssuer"
  say ""
  say "Exit code: 0 ready, 1 something is missing, 2 wrong call, no connection to the cluster or no chart."
}

# --- The cluster ------------------------------------------------------------

kube() {
  if [ -n "$ACTIVE_CONTEXT" ]; then
    kubectl --context "$ACTIVE_CONTEXT" --request-timeout=20s "$@"
  else
    kubectl --request-timeout=20s "$@"
  fi
}

# ask ARGS… — what kubectl answers, in ANSWER. False when there was no answer:
# WHY says why. An object that is absent is an answer: --ignore-not-found.
ask() {
  if ANSWER=$(kube "$@" 2>"$WORK/err" </dev/null); then WHY=""; return 0; fi
  WHY=$(tail -n 1 "$WORK/err")
  ANSWER=""
  return 1
}

# report STATUS TEXT [HINT…] — one line of the check and what to do about it.
#   ok       ready
#   missing  the hub cannot be installed, or would not work, without it
#   warning  works, with what the hint says
#   unknown  this script cannot tell
report() {
  [ "$1" != missing ] || MISSING=$((MISSING + 1))
  [ "$1" != unknown ] || UNKNOWN=$((UNKNOWN + 1))
  printf '%-8s %s\n' "$1" "$2" | clean
  shift 2
  for hint in "$@"; do printf '%s\n' "$hint" | clean | awk '{ print "         " $0 }'; done
}

# unanswered WHAT — the cluster did not say; not the same as "missing".
unanswered() { report unknown "$1: the cluster did not answer" "$WHY"; }

# list FILE [COLUMN] — a column of a tab-separated file on one line, "a, b".
# lines — the same of what comes in.
lines() { awk '{ printf "%s%s", sep, $0; sep = ", " }'; }
list() { awk -F '\t' -v column="${2:-1}" '{ printf "%s%s", sep, $column; sep = ", " }' "$1"; }

# at_least VERSION MAJOR MINOR — VERSION ("v1.33.6+k3s1", "1.9") is that or
# newer. For one that does not read as a version: is_version.
at_least() {
  printf '%s\n' "$1" | awk -v major="$2" -v minor="$3" '
    { sub(/^v/, ""); split($0, part, /[^0-9]/)
      exit (part[1] + 0 > major + 0 || (part[1] + 0 == major + 0 && part[2] + 0 >= minor + 0)) ? 0 : 1 }'
}
is_version() { printf '%s\n' "$1" | grep -Eq '^v?[0-9]+\.[0-9]+'; }

# crd NAME — is the CRD there? ANSWER: its served versions, "v1 v1beta1 ". A
# failed question leaves WHY.
crd() {
  ask get crd "$1" --ignore-not-found -o 'jsonpath={range .spec.versions[?(@.served==true)]}{.name}{" "}{end}' || return 1
  [ -n "$ANSWER" ]
}

need_tools() {
  have kubectl || die "kubectl is not installed"
  have helm || die "helm is not installed: https://helm.sh/docs/intro/install/"
  helm_version=$(helm version --template '{{.Version}}' 2>/dev/null || true)
  is_version "$helm_version" || die "helm does not say its version"
  at_least "$helm_version" 3 14 || die "helm $helm_version is too old: 3.14 or later is needed"
  # One cluster for kubectl and helm, whatever HELM_KUBECONTEXT says. Empty
  # without a kubeconfig, in a pod for example.
  ACTIVE_CONTEXT=$CONTEXT
  [ -n "$ACTIVE_CONTEXT" ] || ACTIVE_CONTEXT=$(kubectl config current-context 2>/dev/null || true)
}

check_kubernetes() {
  # Not `get --raw /version`: there kubectl before 1.34 drops a path in the
  # server's address, as Rancher and other proxies have.
  if ! ask version -o json; then
    die "no connection to the cluster${ACTIVE_CONTEXT:+ (context $ACTIVE_CONTEXT)}: $WHY"
  fi
  [ -z "$ACTIVE_CONTEXT" ] || { say "Context $ACTIVE_CONTEXT, namespace $NAMESPACE"; say ""; }
  kubernetes=$(printf '%s\n' "$ANSWER" | awk '
    /"serverVersion"/ { server = 1 }
    server && /"gitVersion"/ { split($0, part, "\""); print part[4]; exit }')
  if ! is_version "$kubernetes"; then
    report unknown "Kubernetes: the cluster does not say its version"
  elif at_least "$kubernetes" 1 33; then
    report ok "Kubernetes $kubernetes, Helm $helm_version"
  else
    report missing "Kubernetes 1.33 or later: this is $kubernetes"
  fi

  # Not ask: "no" is an answer, and ends with 1.
  allowed=$(kube auth can-i '*' '*' --all-namespaces 2>"$WORK/err" </dev/null || true)
  case "$allowed" in
    yes*) report ok "cluster-admin permissions" ;;
    no*) report missing "cluster-admin permissions" "The chart creates ClusterRoles and CRDs: install it with an account that may." ;;
    *) WHY=$(tail -n 1 "$WORK/err"); unanswered "cluster-admin permissions" ;;
  esac
}

# check_gateway — the Gateway API controller. $WORK/classes: the accepted
# classes, "name<TAB>envoy|traefik|other<TAB>TLSRoute: yes|no|unknown". With
# GATEWAY_CLASS (the values' or the option's) only that one matters. ADDRESSES:
# how many the hub takes.
check_gateway() {
  case "$AGENTS_MODE" in none) ADDRESSES=1 ;; loadBalancer) ADDRESSES=3 ;; *) ADDRESSES=2 ;; esac
  : >"$WORK/classes"
  : >"$WORK/envoy"
  if ! crd gatewayclasses.gateway.networking.k8s.io; then
    if [ -n "$WHY" ]; then unanswered "Gateway API"; return 0; fi
    report missing "a Gateway API controller" \
      "Envoy Gateway 1.9 or later: $GUIDE#1-prerequisites" \
      "Traefik or another one: $TRAEFIK_GUIDE"
    return 0
  fi
  if crd tlsroutes.gateway.networking.k8s.io; then
    case " $ANSWER" in *" v1 "*) served=yes ;; *) served=no ;; esac
  elif [ -n "$WHY" ]; then served=unknown; unanswered "TLSRoute"
  else served=no
  fi
  if ! ask get gatewayclass -o 'jsonpath={range .items[*]}{.metadata.name}{"\t"}{.spec.controllerName}{"\t"}{.status.conditions[?(@.type=="Accepted")].status}{"\t"}{.status.supportedFeatures[*].name}{"\n"}{end}'; then
    unanswered "GatewayClass"
    return 0
  fi
  # The CRD says that the cluster knows TLSRoute, the class whether its
  # controller serves it. Not every controller lists its features; Envoy
  # Gateway and Traefik serve what the CRDs have.
  printf '%s\n' "$ANSWER" | awk -F '\t' -v served="$served" '$1 != "" && $3 == "True" {
    kind = "other"
    if ($2 ~ /^gateway\.envoyproxy\.io\//) kind = "envoy"
    if ($2 ~ /^traefik\.io\//) kind = "traefik"
    tls = served
    if (tls == "yes" && $4 != "") tls = (index(" " $4 " ", " TLSRoute ") ? "yes" : "no")
    else if (tls == "yes" && kind == "other") tls = "unknown"
    print $1 "\t" kind "\t" tls }' >"$WORK/classes"
  waiting=$(printf '%s\n' "$ANSWER" | awk -F '\t' '$1 != "" && $3 != "True" { printf "%s%s", sep, $1; sep = ", " }')

  if [ -n "$GATEWAY_CLASS" ]; then
    awk -F '\t' -v name="$GATEWAY_CLASS" '$1 == name' "$WORK/classes" >"$WORK/used"
    if [ ! -s "$WORK/used" ]; then
      report missing "GatewayClass $GATEWAY_CLASS, accepted by its controller" "Accepted here: $(list "$WORK/classes")"
      return 0
    fi
  else
    cp "$WORK/classes" "$WORK/used"
  fi
  if [ ! -s "$WORK/used" ]; then
    if [ -n "$waiting" ]; then
      report missing "a GatewayClass its controller accepted (not accepted: $waiting)" "Is the controller running? $GUIDE#1-prerequisites"
    else
      report missing "a GatewayClass" "The step after the controller's helm install: $GUIDE#1-prerequisites"
    fi
    return 0
  fi

  # One line for the classes that are alike: some clouds bring eight.
  tls_hint="Gateway API 1.5 or later has it. Without it: mode: loadBalancer."
  tls_init="init then gives the agents' endpoints two LoadBalancer Services of their own."
  for tls in yes no unknown; do
    names=$(awk -F '\t' -v tls="$tls" '$3 == tls { print $1 }' "$WORK/used" | lines)
    [ -n "$names" ] || continue
    case "$AGENTS_MODE $tls" in
      loadBalancer* | none*) report ok "GatewayClass $names" ;;
      *yes) report ok "GatewayClass $names, with TLSRoute v1 for the agents' endpoints" ;;
      "gateway no") report missing "TLSRoute v1 served by GatewayClass $names, for agents.gateway.ingress.mode: gateway" "$tls_hint" ;;
      "gateway unknown") report unknown "whether GatewayClass $names serves TLSRoute v1, for agents.gateway.ingress.mode: gateway" "$tls_hint" ;;
      *no) report warning "GatewayClass $names serves no TLSRoute v1 (Gateway API 1.5 or later)" "$tls_init" ;;
      *) report unknown "whether GatewayClass $names serves TLSRoute v1 (Gateway API 1.5 or later)" "$tls_init" ;;
    esac
  done
  # What init will write then, for what is said of addresses.
  if [ -z "$AGENTS_MODE" ] && ! awk -F '\t' '$3 == "yes" { found = 1 } END { exit found ? 0 : 1 }' "$WORK/used"; then
    ADDRESSES=3
  fi

  if grep -q "$(printf '\tenvoy\t')" "$WORK/used"; then check_envoy_gateway; fi
}

# check_envoy_gateway — its controllers: GATEWAY_NAMESPACE, unless it was
# given, and the version.
check_envoy_gateway() {
  # Only if every class in question is Envoy Gateway's is an old one in the way.
  too_old=missing
  if grep -qv "$(printf '\tenvoy\t')" "$WORK/used"; then too_old=warning; fi
  if ! ask get deployments --all-namespaces -l control-plane=envoy-gateway \
    -o 'jsonpath={range .items[*]}{.metadata.namespace}{"\t"}{.spec.template.spec.containers[?(@.name=="envoy-gateway")].image}{"\n"}{end}'; then
    unanswered "Envoy Gateway"
    return 0
  fi
  # The version is the image's tag: after the last colon, a digest cut off.
  printf '%s\n' "$ANSWER" | awk -F '\t' '$1 != "" { sub(/@.*/, "", $2); n = split($2, part, ":"); print $1 "\t" part[n] }' >"$WORK/envoy"
  if [ -n "$GATEWAY_NAMESPACE" ] && [ -s "$WORK/envoy" ]; then
    awk -F '\t' -v name="$GATEWAY_NAMESPACE" '$1 == name' "$WORK/envoy" >"$WORK/envoy-used"
    if [ ! -s "$WORK/envoy-used" ]; then
      report warning "no Envoy Gateway controller in namespace $GATEWAY_NAMESPACE" "Found in: $(list "$WORK/envoy")." \
        "The chart puts the autoscaler of the Gateway's proxy there; if there is no such namespace, the installation stops."
      return 0
    fi
    mv "$WORK/envoy-used" "$WORK/envoy"
  fi
  case "$(grep -c . "$WORK/envoy")" in
    1) ;;
    0)
      report unknown "Envoy Gateway: its controller was not found" \
        "It must be 1.9 or later, in the namespace gateway.controllerNamespace names; init asks for it."
      return 0
      ;;
    *)
      report unknown "several Envoy Gateways: $(list "$WORK/envoy")" \
        "The one that serves the class must be 1.9 or later. init asks for its namespace."
      return 0
      ;;
  esac
  GATEWAY_NAMESPACE=$(list "$WORK/envoy")
  envoy_version=$(list "$WORK/envoy" 2)
  if ! is_version "$envoy_version"; then
    report unknown "Envoy Gateway in $GATEWAY_NAMESPACE: its version is not in the image's name" "It must be 1.9 or later."
  elif at_least "$envoy_version" 1 9; then
    report ok "Envoy Gateway $envoy_version in $GATEWAY_NAMESPACE"
  else
    report "$too_old" "Envoy Gateway 1.9 or later: $GATEWAY_NAMESPACE runs $envoy_version" "$GUIDE#envoy-gateway"
  fi
}

# check_certificates — cert-manager and its issuers: $WORK/issuers, the ready
# ones. ISSUER_NEEDED=no with a certificate of one's own; the agents' endpoints
# need cert-manager either way.
check_certificates() {
  : >"$WORK/issuers"
  if ! crd certificates.cert-manager.io; then
    if [ -n "$WHY" ]; then unanswered "cert-manager"; return 0; fi
    report missing "cert-manager" "$GUIDE#1-prerequisites"
    return 0
  fi
  report ok "cert-manager"
  [ "$ISSUER_NEEDED" = yes ] || return 0
  if ! ask get clusterissuers.cert-manager.io -o 'jsonpath={range .items[*]}{.metadata.name}{"\t"}{.status.conditions[?(@.type=="Ready")].status}{"\t"}{.spec.acme.server}{"\n"}{end}'; then
    unanswered "ClusterIssuer"
    return 0
  fi
  printf '%s\n' "$ANSWER" | awk -F '\t' '$2 == "True" { print $1 "\t" $3 }' >"$WORK/issuers"
  if [ -n "$CLUSTER_ISSUER" ]; then
    awk -F '\t' -v name="$CLUSTER_ISSUER" '$1 == name' "$WORK/issuers" >"$WORK/used"
    if [ ! -s "$WORK/used" ]; then
      report missing "ClusterIssuer $CLUSTER_ISSUER, ready" "Ready here: $(list "$WORK/issuers")"
      return 0
    fi
  else
    cp "$WORK/issuers" "$WORK/used"
  fi
  if [ ! -s "$WORK/used" ]; then
    report missing "a ready ClusterIssuer, for the UI's certificate" \
      "$GUIDE#1-prerequisites" \
      "Or your own certificate in a Secret: init --tls-secret NAME."
  elif awk -F '\t' '$2 != "" { found = 1 } END { exit found ? 0 : 1 }' "$WORK/used"; then
    report ok "ClusterIssuer $(list "$WORK/used")" \
      "An ACME one (Let's Encrypt) needs a DNS-01 solver: the hub's Gateway listens on HTTPS only."
  else
    report ok "ClusterIssuer $(list "$WORK/used")"
  fi
}

# check_vpa — VPA: yes, no or unknown. VPA_WANTED: what the values say, empty
# without them.
check_vpa() {
  VPA=unknown
  if crd verticalpodautoscalers.autoscaling.k8s.io; then
    VPA=yes
    report ok "Vertical Pod Autoscaler"
    return 0
  elif [ -n "$WHY" ]; then
    unanswered "Vertical Pod Autoscaler"
    return 0
  fi
  VPA=no
  case "$VPA_WANTED" in
    false) report ok "no Vertical Pod Autoscaler, and the values do without it" ;;
    "") report warning "no Vertical Pod Autoscaler" "The hub works without it; init turns its use off in the values." ;;
    *) report missing "the Vertical Pod Autoscaler, which the values use" "Or without it: vpa.enabled: false and scout.autoscaling.mode: none." ;;
  esac
}

check_network() {
  case "$ADDRESSES" in
    1) takes="The hub takes one, on port 443." ;;
    2) takes="The hub takes two, one for the UI and one for the agents, both on port 443. With Traefik they share its one." ;;
    *) takes="The hub takes three, all on port 443: one for the UI and two for the agents." ;;
  esac
  if ! ask get services --all-namespaces -o 'jsonpath={range .items[?(@.spec.type=="LoadBalancer")]}{.metadata.namespace}/{.metadata.name}{"\t"}{.status.loadBalancer.ingress[*].ip}{.status.loadBalancer.ingress[*].hostname}{"\n"}{end}'; then
    unanswered "LoadBalancer addresses"
  elif printf '%s\n' "$ANSWER" | awk -F '\t' '$2 != "" { found = 1 } END { exit found ? 0 : 1 }'; then
    report ok "LoadBalancer Services get an address" "$takes"
  elif [ -n "$ANSWER" ]; then
    report warning "no LoadBalancer Service has an address: $(printf '%s\n' "$ANSWER" | awk -F '\t' 'NR == 1 { print $1 }') waits for one" \
      "Without an address nobody reaches the hub: a cloud's load balancer, or MetalLB, gives them." "$takes"
  else
    report unknown "LoadBalancer addresses: there is no such Service to look at" \
      "A cloud's load balancer, or MetalLB, gives them." "$takes"
  fi
  report unknown "NetworkPolicy: a cluster does not say whether it enforces them" \
    "The hub relies on it: Calico, Cilium and k3s do, plain flannel does not."
}

# check_hubs — hubs of this cluster, and what earlier ones left. HUB=yes: one
# runs in $NAMESPACE. INSTALLED, INSTALLED_IN: its Helm release and where Helm
# keeps it; empty when another tool installed it, as Argo CD does.
# $WORK/registries: who keeps agents' records where, "namespace<TAB>hub"; an
# uninstall leaves them.
check_hubs() {
  : >"$WORK/registries"
  if ! ask get deployments --all-namespaces -l app=scout,app.kubernetes.io/part-of=vorp \
    -o 'jsonpath={range .items[*]}{.metadata.namespace}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-namespace}{"\n"}{end}'; then
    unanswered "other hubs"
    return 0
  fi
  printf '%s\n' "$ANSWER" | awk -F '\t' '$1 != ""' >"$WORK/hubs"
  if ! ask get configmaps --all-namespaces --field-selector metadata.name=vorpilot-registry-owner \
    -o 'jsonpath={range .items[*]}{.metadata.namespace}{"\t"}{.data.hub-namespace}{"\n"}{end}'; then
    unanswered "other hubs' agents"
    return 0
  fi
  printf '%s\n' "$ANSWER" | awk -F '\t' '$1 != ""' >"$WORK/registries"
  if ! ask get crd -o 'jsonpath={range .items[*]}{.metadata.name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-name}{"\t"}{.metadata.annotations.meta\.helm\.sh/release-namespace}{"\n"}{end}'; then
    unanswered "the hub's CRDs"
    return 0
  fi
  printf '%s\n' "$ANSWER" | awk -F '\t' '$1 ~ /\.vortilis\.com$/ {
    owner = ($2 == "" ? "no Helm release" : "release " $2 " in namespace " $3)
    if (!(owner in seen)) { seen[owner] = 1; print owner } }' >"$WORK/crds"

  awk -F '\t' -v own="$NAMESPACE" '$1 == own' "$WORK/hubs" >"$WORK/own-hub"
  awk -F '\t' -v own="$NAMESPACE" '$1 != own' "$WORK/hubs" >"$WORK/other-hubs"
  if [ -s "$WORK/own-hub" ]; then
    HUB=yes
    INSTALLED=$(list "$WORK/own-hub" 2)
    INSTALLED_IN=$(list "$WORK/own-hub" 3)
    how="not by Helm itself"
    [ -z "$INSTALLED" ] || how="release $INSTALLED"
    report ok "a hub is installed in namespace $NAMESPACE, $how"
  fi
  if [ -s "$WORK/other-hubs" ]; then
    report warning "another hub runs in this cluster: namespace $(list "$WORK/other-hubs")" \
      "A second one takes a few steps more: $GUIDE#several-hubs-in-one-cluster"
  fi
  # Records without a hub: kept on purpose, so that a hub installed again knows its agents.
  while IFS="$(printf '\t')" read -r name hub <&3; do
    if awk -F '\t' -v hub="$hub" '$1 == hub { found = 1 } END { exit found ? 0 : 1 }' "$WORK/hubs"; then continue; fi
    report ok "agents' records of an earlier hub in namespace ${hub:-(not recorded)} are kept in $name"
  done 3<"$WORK/registries"
  if [ -s "$WORK/crds" ]; then report ok "the hub's CRDs are there, owned by $(list "$WORK/crds")"; fi
}

check_cluster() {
  check_kubernetes
  check_gateway
  check_certificates
  check_vpa
  check_network
  check_hubs
}

# --- The identity provider --------------------------------------------------

# json_value FILE KEY — a top-level key's value: a string, or the strings of an
# array separated by spaces. False when it is absent or of another type. Only
# the top level: Keycloak repeats token_endpoint inside mtls_endpoint_aliases.
json_value() {
  awk -v want="$2" '
    { text = text $0 "\n" }
    END {
      n = length(text); depth = 0; name = ""; found = 0; out = ""
      for (i = 1; i <= n; i++) {
        c = substr(text, i, 1)
        if (c == "\"") {
          s = ""; bad = 0
          for (i++; i <= n; i++) {
            c = substr(text, i, 1)
            if (c == "\"") break
            if (c == "\\") {
              i++; c = substr(text, i, 1)
              # An address needs only these; anything else is refused.
              if (c != "/" && c != "\"" && c != "\\") bad = 1
            }
            s = s c
          }
          if (depth == 1 && name == "") name = s
          else if (name == want && (depth == 1 || (depth == 2 && array))) {
            if (bad || s ~ /[\001-\037\177]/) exit 1
            out = out (found ? " " : "") s; found = 1
          }
        } else if (c == "{" || c == "[") {
          depth++
          if (depth == 2) array = (c == "[")
        } else if (c == "}" || c == "]") depth--
        else if (c == "," && depth == 1) name = ""
      }
      if (!found) exit 1
      print out
    }' <"$1"
}

# discover URL — the provider's own description, into OIDC_*. False with WHY.
discover() {
  case "$1" in https://?* | http://?*) ;; *) WHY="an address starts with https://"; return 1 ;; esac
  have curl || die "curl is not installed"
  if ! curl -fsSL --max-time 20 "${1%/}/.well-known/openid-configuration" >"$WORK/oidc.json" 2>"$WORK/err" </dev/null; then
    WHY="${1%/}/.well-known/openid-configuration: $(tail -n 1 "$WORK/err")"
    return 1
  fi
  WHY="${1%/}/.well-known/openid-configuration does not describe an OIDC provider"
  OIDC_ISSUER=$(json_value "$WORK/oidc.json" issuer) || return 1
  OIDC_LOGIN=$(json_value "$WORK/oidc.json" authorization_endpoint) || return 1
  OIDC_REDEEM=$(json_value "$WORK/oidc.json" token_endpoint) || return 1
  OIDC_JWKS=$(json_value "$WORK/oidc.json" jwks_uri) || return 1
  # Tokens carry this name character for character; a trailing slash is the
  # provider's to have or not.
  if [ "${OIDC_ISSUER%/}" != "${1%/}" ]; then
    WHY="this provider calls itself $OIDC_ISSUER: use that address"
    return 1
  fi
  WHY=""
}

# report_scopes — of the scopes the hub asks for, those the provider does not
# list. Nothing to say when it lists none at all.
report_scopes() {
  listed=$(json_value "$WORK/oidc.json" scopes_supported) || return 0
  absent=""
  for scope in $(value oauth2Proxy.config.scope); do
    case " $listed " in *" $scope "*) ;; *) absent="$absent $scope" ;; esac
  done
  [ -z "$absent" ] || report warning "the identity provider does not list the scopes:$absent" \
    "If it refuses the sign-in, leave them out of oauth2Proxy.config.scope; the ID token" \
    "still has to carry the user's groups."
}

# --- The chart and the values file ------------------------------------------

# last_error — what Helm complains about; its warnings come before.
last_error() {
  awk '/^Error/ { found = 1 } found { print } END { exit found ? 0 : 1 }' "$WORK/err" || tail -n 3 "$WORK/err"
}

# fetch_chart — the chart as a file, CHART_FILE: once, so that everything below
# is about the same one, and a registry that is down is not taken for a refusal.
fetch_chart() {
  CHART_FILE=$CHART
  if [ ! -e "$CHART" ]; then
    mkdir "$WORK/chart"
    set -- pull "$CHART" --destination "$WORK/chart"
    [ -z "$CHART_VERSION" ] || set -- "$@" --version "$CHART_VERSION"
    helm "$@" >/dev/null 2>"$WORK/err" </dev/null || die "cannot fetch the chart $CHART: $(last_error)"
    for CHART_FILE in "$WORK"/chart/*.tgz; do :; done
  fi
  mkdir -p "$WORK/reader/templates"
  helm show values "$CHART_FILE" >"$WORK/reader/values.yaml" 2>"$WORK/err" </dev/null ||
    die "cannot read the chart $CHART: $(last_error)"
}

# read_values FILE — makes `value` answer from it over the chart's own
# defaults. Helm reads it, not this script: a chart of one template, with the
# hub's default values, prints what is needed. False with WHY.
read_values() {
  printf 'apiVersion: v2\nname: reader\nversion: 0.0.1\n' >"$WORK/reader/Chart.yaml"
  cat >"$WORK/reader/templates/values.yaml" <<'EOF'
{{- $values := .Values | toJson | fromJson }}
{{- range $path := list "namespace" "gateway.className" "gateway.hostname" "gateway.controllerNamespace"
      "gateway.listenerPort" "clusterIssuerName" "certificate.create" "certificate.secretName" "vpa.enabled"
      "idp.provider" (printf "idp.%s.issuerUrl" (toString $values.idp.provider)) "oauth2Proxy.existingSecret"
      "oauth2Proxy.config.scope" "scout.kubeconfig.secretName" "scout.kubeconfig.secretKey" "agents.enabled"
      "agents.gateway.ingress.enabled" "agents.gateway.ingress.mode" "agents.gateway.ingress.controlHostname"
      "agents.gateway.ingress.tunnelHostname" "agents.gateway.ingress.listenerPort" }}
{{- $at := $values }}
{{- range splitList "." $path }}
{{- if kindIs "map" $at }}{{ $at = get $at . }}{{ else }}{{ $at = "" }}{{ end }}
{{- end }}
{{- if kindIs "invalid" $at }}{{ $at = "" }}{{ end }}
{{ $path }}: {{ $at | toString | replace "\n" " " | replace "'" "''" | squote }}
{{- end }}
EOF
  if helm template reader "$WORK/reader" -f "$1" >"$WORK/values" 2>"$WORK/err" </dev/null; then WHY=""; return 0; fi
  WHY=$(last_error)
  return 1
}

# value KEY — of the file last read; empty when it is not set.
value() {
  awk -v start="$1: \047" 'index($0, start) == 1 {
    text = substr($0, length(start) + 1); text = substr(text, 1, length(text) - 1)
    gsub(/\047\047/, "\047", text); print text; exit }' <"$WORK/values"
}

# resolves NAME — 0 it does, 1 it does not, 2 there is no tool to ask.
resolves() {
  if have getent; then getent hosts "$1" >/dev/null 2>&1 || return 1; return 0; fi
  # dig ends with 0 for no answer too; its own complaints start with ";".
  if have dig; then dig +short +time=5 +tries=1 "$1" 2>/dev/null | grep -qv '^;' || return 1; return 0; fi
  if have host; then host -W 5 "$1" >/dev/null 2>&1 || return 1; return 0; fi
  return 2
}

# check_values — what the values name, beyond the cluster's own parts.
check_values() {
  if [ "$(awk -F '\t' -v name="$GATEWAY_CLASS" '$1 == name { print $2 }' "$WORK/classes")" = traefik ]; then
    set -- gateway.listenerPort
    [ "$AGENTS_MODE" != gateway ] || set -- "$@" agents.gateway.ingress.listenerPort
    for key in "$@"; do
      [ "$(value "$key")" != 443 ] || report warning "$key is 443" \
        "Traefik binds a listener by its entry point's port, 8443 unless you changed it: $TRAEFIK_GUIDE"
    done
  fi

  set -- gateway.hostname
  [ "$AGENTS_MODE" = none ] || set -- "$@" agents.gateway.ingress.controlHostname agents.gateway.ingress.tunnelHostname
  for key in "$@"; do
    name=$(value "$key")
    [ -n "$name" ] || continue
    code=0; resolves "$name" || code=$?
    case "$code" in
      0) report ok "$name is in DNS" ;;
      1) report warning "$name is not in DNS" "Its address is known once the hub is installed: $GUIDE#5-dns" ;;
      *) report unknown "$name: no getent, dig or host here to look it up" ;;
    esac
  done

  key="idp.$(value idp.provider).issuerUrl"
  address=$(value "$key")
  if ! discover "$address"; then
    report warning "the identity provider does not answer from this machine: $key" "$WHY" "The hub's pods have to reach it."
  elif [ "$OIDC_ISSUER" != "$address" ]; then
    report missing "the identity provider's exact name: it is $OIDC_ISSUER" "$key is $address: every token would be refused."
  else
    report ok "the identity provider answers: $OIDC_ISSUER"
    report_scopes
  fi

  name=$(value oauth2Proxy.existingSecret)
  [ -z "$name" ] || check_secret "$name" client-secret cookie-secret
  check_secret "$(value scout.kubeconfig.secretName)" "$(value scout.kubeconfig.secretKey)"
  [ "$ISSUER_NEEDED" = yes ] || check_secret "$(value certificate.secretName)" tls.crt tls.key

  if [ "$MISSING" -gt 0 ]; then
    say ""
    say "The chart was not tried with $VALUES: first what is missing."
  elif [ -n "$HUB" ] && [ -z "$INSTALLED" ]; then
    report unknown "whether the chart takes $VALUES" "The hub was not installed by Helm itself: ask the tool that did it, Argo CD for example."
  elif dry_run "$WORK/file.yaml"; then
    report ok "the chart takes $VALUES"
  else
    report missing "values the chart takes: it refuses $VALUES" "$WHY"
  fi
}

# check_secret NAME KEY… — a Secret of the hub's namespace has these keys. Only
# the names of the keys are read, never what is in them.
check_secret() {
  secret_name=$1; shift
  # shellcheck disable=SC2016 # Go template variables, not the shell's
  if ! ask get secret "$secret_name" -n "$NAMESPACE" --ignore-not-found -o 'go-template={{range $key, $data := .data}}{{$key}}{{" "}}{{end}}'; then
    unanswered "Secret $secret_name"
    return 0
  fi
  absent=""
  for key in "$@"; do
    case " $ANSWER" in *" $key "*) ;; *) absent="$absent $key" ;; esac
  done
  if [ -z "$absent" ]; then
    report ok "Secret $secret_name in namespace $NAMESPACE"
  else
    report missing "Secret $secret_name in namespace $NAMESPACE with:$absent" "$GUIDE#3-secrets"
  fi
}

# dry_run FILE — the chart's own opinion of the file: Helm renders it against
# the cluster and installs nothing. False with WHY.
dry_run() {
  if [ -n "$HUB" ]; then
    set -- upgrade "$INSTALLED" "$CHART_FILE" -f "$1" --namespace "${INSTALLED_IN:-$NAMESPACE}" --dry-run=server
  else
    set -- install "$RELEASE" "$CHART_FILE" -f "$1" --namespace "$NAMESPACE" --dry-run=server
  fi
  [ -z "$ACTIVE_CONTEXT" ] || set -- "$@" --kube-context "$ACTIVE_CONTEXT"
  if helm "$@" >/dev/null 2>"$WORK/err" </dev/null; then WHY=""; return 0; fi
  WHY=$(last_error)
  return 1
}

run_check() {
  if [ -n "$VALUES" ]; then
    [ -f "$VALUES" ] && [ -r "$VALUES" ] || die "cannot read $VALUES"
    fetch_chart
    # A copy: Helm would take a comma in the name for two files.
    cat <"$VALUES" >"$WORK/file.yaml"
    read_values "$WORK/file.yaml" || fail "Helm cannot read $VALUES: $WHY"
    # The chart installs into its value `namespace`, whatever helm's flag says.
    named=$(value namespace)
    if [ -n "$NAMESPACE" ] && [ "$NAMESPACE" != "$named" ]; then
      die "--namespace is $NAMESPACE, but $VALUES installs the hub into $named (its value \"namespace\")"
    fi
    NAMESPACE=$named
    GATEWAY_NAMESPACE=$(value gateway.controllerNamespace)
    # An empty name is one that nothing has, not a question left open.
    GATEWAY_CLASS=$(value gateway.className)
    GATEWAY_CLASS=${GATEWAY_CLASS:-(empty)}
    CLUSTER_ISSUER=$(value clusterIssuerName)
    CLUSTER_ISSUER=${CLUSTER_ISSUER:-(empty)}
    [ "$(value certificate.create)" != false ] || ISSUER_NEEDED=no
    VPA_WANTED=$(value vpa.enabled)
    AGENTS_MODE=none
    if [ "$(value agents.enabled)" = true ] && [ "$(value agents.gateway.ingress.enabled)" = true ]; then
      AGENTS_MODE=$(value agents.gateway.ingress.mode)
    fi
  fi
  [ -n "$NAMESPACE" ] || NAMESPACE=vorpilot
  check_cluster
  [ -z "$VALUES" ] || check_values
  say ""
  if [ "$MISSING" -gt 0 ]; then
    say "Not ready: $MISSING missing."
  elif [ "$UNKNOWN" -gt 0 ]; then
    say "Nothing is missing; $UNKNOWN to look at yourself."
  else
    say "Ready."
  fi
  if [ -z "$VALUES" ] && [ -z "$HUB" ]; then
    say ""
    say "Beyond the cluster, init asks for:"
    say "  - an OIDC identity provider (tested with Dex, Keycloak and Authentik)"
    say "    and a client for the hub in it: people sign in only through it"
    say "  - the provider's group of VorPilot admins"
    say "  - three DNS names: the UI, the agents' control and tunnel endpoints"
    say ""
    next="Next"
    [ "$MISSING" -eq 0 ] || next="Once nothing is missing"
    say "$next: sh vorpilot-server.sh init$(own_options)"
  fi
  [ "$MISSING" -eq 0 ] || exit 1
}

# --- init -------------------------------------------------------------------

# question VARIABLE TEXT DEFAULT TEST OPTION — the option's value if it was
# given, else the person's answer; TEST is a function that refuses an answer
# with WHY. Without a terminal nothing is asked: the default, or an error that
# names the option.
question() {
  eval "answer=\${$1}"
  if [ -z "$answer" ] && [ ! -t 0 ]; then
    answer=$3
    [ -n "$answer" ] || die "$5 is needed (there is no terminal to ask on)"
  fi
  if [ -n "$answer" ]; then
    if "$4" "$answer"; then eval "$1=\$answer"; return 0; fi
    # A provider that does not answer is no wrong call.
    [ "$4" != discover ] || fail "$5: $WHY"
    die "$5: $WHY"
  fi
  while :; do
    printf '%s%s: ' "$2" "${3:+ [$3]}" >&2
    IFS= read -r answer || fail "no answer"
    [ -n "$answer" ] || answer=$3
    if [ -z "$answer" ]; then warn "  An answer is needed."; continue; fi
    if "$4" "$answer"; then break; fi
    warn "  $WHY"
  done
  eval "$1=\$answer"
}

# The tests of answers.
is_label() {
  if [ "${#1}" -le 63 ] && printf '%s\n' "$1" | grep -Eq '^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'; then return 0; fi
  WHY="\"$1\" is not a Kubernetes name: up to 63 lower-case letters, digits and -"
  return 1
}
is_object() {
  if [ "${#1}" -le 253 ] && printf '%s\n' "$1" | grep -Eq '^[a-z0-9]([-.a-z0-9]*[a-z0-9])?$'; then return 0; fi
  WHY="\"$1\" is not a name of a Kubernetes object"
  return 1
}
is_hostname() {
  if [ "${#1}" -le 253 ] && printf '%s\n' "$1" | grep -Eq '^([a-z0-9]([-a-z0-9]*[a-z0-9])?\.)+[a-z0-9]([-a-z0-9]*[a-z0-9])?$'; then return 0; fi
  WHY="\"$1\" is not a DNS name such as vorpilot.example.com (lower case, no https://)"
  return 1
}
is_text() {
  case "$1" in
    *[[:cntrl:]]*) WHY="one line of text is needed"; return 1 ;;
  esac
}
is_groups() {
  is_text "$1" || return 1
  if printf '%s\n' "$1" | grep -Eq '^[^,]*[^, ][^,]*(,[^,]*[^, ][^,]*)*$'; then return 0; fi
  WHY="groups separated by commas are needed"
  return 1
}
is_registry() {
  is_label "$1" || return 1
  if [ "$1" = "$NAMESPACE" ]; then WHY="it has to be another namespace than the hub's"; return 1; fi
  hub=$(awk -F '\t' -v name="$1" '$1 == name { print $2 }' "$WORK/registries")
  if [ -z "$hub" ] || [ "$hub" = "$NAMESPACE" ]; then return 0; fi
  WHY="$1 keeps the agents of the hub in namespace $hub: every hub needs its own"
  return 1
}
is_class() { listed_in "$1" "$WORK/classes" "GatewayClass"; }
is_issuer() { listed_in "$1" "$WORK/issuers" "ready ClusterIssuer"; }
listed_in() {
  if awk -F '\t' -v name="$1" '$1 == name { found = 1 } END { exit found ? 0 : 1 }' "$2"; then return 0; fi
  WHY="there is no $3 \"$1\"; there is: $(list "$2")"
  return 1
}

# only FILE — its first column when it has just one line, a default for the
# question; empty otherwise.
only() { awk -F '\t' 'NR == 1 { name = $1 } END { if (NR == 1) print name }' "$1"; }

# yaml VALUE — as a single-quoted YAML string.
yaml() { printf '%s\n' "$1" | awk '{ gsub(/\047/, "\047\047"); printf "\047%s\047", $0 }'; }

# word VALUE — as one word of a shell command.
word() {
  case "$1" in
    "" | *[!A-Za-z0-9_./:@%+=,-]*) printf '%s\n' "$1" | awk '{ gsub(/\047/, "\047\\\047\047"); printf "\047%s\047", $0 }' ;;
    *) printf '%s' "$1" ;;
  esac
}

# own_options — the options of this run that check needs too.
own_options() {
  [ -z "$CONTEXT" ] || printf ' --context %s' "$(word "$CONTEXT")"
  [ "$NAMESPACE" = vorpilot ] || printf ' --namespace %s' "$NAMESPACE"
  [ "$RELEASE" = vorpilot ] || printf ' --release %s' "$RELEASE"
  [ "$CHART" = "$DEFAULT_CHART" ] || printf ' --chart %s' "$(word "$CHART")"
  [ "$CHART_VERSION" = "$OWN_VERSION" ] || printf ' --version %s' "$(word "$CHART_VERSION")"
}

write_values() {
  # Traefik's entry point websecure; 443, the chart's default, for the others.
  listener=""
  [ "$kind" != traefik ] || listener=8443
  say "# Helm values of the VorPilot Server hub, written by vorpilot-server.sh init."
  say "# No secrets here. Every option: helm show values $CHART${CHART_VERSION:+ --version $CHART_VERSION}"
  say "namespace: $(yaml "$NAMESPACE")"
  say "gateway:"
  say "  className: $(yaml "$GATEWAY_CLASS")"
  say "  hostname: $(yaml "$HOSTNAME_UI")"
  if [ "$kind" = envoy ]; then
    say "  controllerNamespace: $(yaml "$GATEWAY_NAMESPACE")   # of the Envoy Gateway controller"
  else
    [ -z "$listener" ] || say "  listenerPort: $listener   # the port of Traefik's entry point websecure"
    say "  envoyGateway:"
    say "    enabled: false   # another Gateway API controller"
  fi
  if [ -n "$TLS_SECRET" ]; then
    say "certificate:"
    say "  create: false"
    say "  secretName: $(yaml "$TLS_SECRET")"
  else
    say "clusterIssuerName: $(yaml "$CLUSTER_ISSUER")"
    say "certificate:"
  fi
  say "  dnsNames: [$(yaml "$HOSTNAME_UI")]"
  say "idp:"
  say "  provider: oidc"
  say "  oidc:   # as the provider describes itself, character for character"
  say "    issuerUrl: $(yaml "$OIDC_ISSUER")"
  say "    loginUrl: $(yaml "$OIDC_LOGIN")"
  say "    redeemUrl: $(yaml "$OIDC_REDEEM")"
  say "    jwksUrl: $(yaml "$OIDC_JWKS")"
  say "    clientId: $(yaml "$CLIENT_ID")"
  say "oauth2Proxy:"
  say "  existingSecret: vorpilot-oidc"
  say "  config:"
  say "    redirectUrl: https://$HOSTNAME_UI/oauth2/callback"
  say "scout:"
  say "  config:"
  say "    adminGroups: $(yaml "$ADMIN_GROUPS")"
  if [ "$VPA" = no ]; then
    say "  autoscaling:"
    say "    mode: none   # no Vertical Pod Autoscaler in the cluster"
    say "vpa:"
    say "  enabled: false"
  fi
  say "agents:"
  say "  enabled: true"
  say "  crd:"
  say "    create: true"
  say "  registry:   # the hub's records of its agents; one per hub, and it stays when the hub is uninstalled"
  say "    namespace: $(yaml "$REGISTRY")"
  say "    createNamespace: true"
  say "  gateway:"
  say "    ingress:"
  say "      enabled: true"
  say "      controlHostname: $(yaml "$HOSTNAME_AGENTS")"
  say "      tunnelHostname: $(yaml "$HOSTNAME_TUNNEL")"
  if [ "$tls" = yes ]; then
    say "      mode: gateway"
    [ -z "$listener" ] || say "      listenerPort: $listener"
  else
    # It works with every controller; TLSRoute is not known to.
    say "      mode: loadBalancer   # GatewayClass $GATEWAY_CLASS is not known to serve TLSRoute v1"
  fi
}

print_next() {
  kubectl_command="kubectl${CONTEXT:+ --context $(word "$CONTEXT")}"
  say "Next, by you:"
  say ""
  say "1. In the identity provider, the client $CLIENT_ID with the redirect URI"
  say "   https://$HOSTNAME_UI/oauth2/callback and the user's email and groups in the ID token."
  say ""
  say "2. The client's secret. Paste this line alone, then type the secret: it is not shown."
  say ""
  say "stty -echo; IFS= read -r CLIENT_SECRET; stty echo"
  say ""
  say "   Then the namespace and its Secrets."
  say ""
  say "$kubectl_command create namespace $NAMESPACE"
  # Through stdin: arguments show in the machine's process list.
  say "$kubectl_command -n $NAMESPACE create secret generic vorpilot-oidc --from-env-file=/dev/stdin <<EOF"
  say "client-secret=\${CLIENT_SECRET:?}"
  say "cookie-secret=\$(openssl rand -base64 32 | tr '+/' '-_')"
  say "EOF"
  say "unset CLIENT_SECRET"
  say "printf 'apiVersion: v1\\nkind: Config\\nclusters: []\\ncontexts: []\\nusers: []\\n' | gzip -c > kubeconfig.gz"
  say "$kubectl_command -n $NAMESPACE create secret generic $(value scout.kubeconfig.secretName) --from-file=$(value scout.kubeconfig.secretKey)=kubeconfig.gz"
  if [ -n "$TLS_SECRET" ]; then
    say "$kubectl_command -n $NAMESPACE create secret tls $TLS_SECRET --cert=tls.crt --key=tls.key"
  fi
  say ""
  say "3. Look once more, then install."
  say ""
  say "sh vorpilot-server.sh check --values $(word "$OUTPUT")$(own_options)"
  say "helm install $RELEASE $(word "$CHART")${CHART_VERSION:+ --version $(word "$CHART_VERSION")} \\"
  say "  --namespace $NAMESPACE${CONTEXT:+ --kube-context $(word "$CONTEXT")} -f $(word "$OUTPUT")"
  say ""
  say "4. DNS, sign-in and the clusters: $GUIDE#5-dns"
  say "   Where the guide says vorp-agent-registry, yours is $REGISTRY."
}

run_init() {
  if [ -d "$OUTPUT" ]; then die "--output: $OUTPUT is a directory"; fi
  if [ -e "$OUTPUT" ] && [ -z "$FORCE" ]; then fail "$OUTPUT exists: --force overwrites it, --output names another file"; fi
  if [ -n "$TLS_SECRET" ]; then
    [ -z "$CLUSTER_ISSUER" ] || die "--tls-secret and --cluster-issuer exclude each other"
    is_object "$TLS_SECRET" || die "--tls-secret: $WHY"
    ISSUER_NEEDED=no
  fi
  question NAMESPACE "Namespace of the hub" vorpilot is_label --namespace
  fetch_chart
  : >"$WORK/file.yaml"
  read_values "$WORK/file.yaml" || die "cannot read the chart $CHART: $WHY"

  check_cluster
  say ""
  if [ -n "$HUB" ]; then
    warn "Nothing was written: a hub runs in namespace $NAMESPACE, and a new file would replace its settings."
    warn "Change the values it was installed with instead${INSTALLED:+:}"
    [ -z "$INSTALLED" ] || warn "  helm get values $(word "$INSTALLED") -n $(word "${INSTALLED_IN:-$NAMESPACE}")${CONTEXT:+ --kube-context $(word "$CONTEXT")} -o yaml > $(word "$OUTPUT")"
    exit 1
  fi
  [ "$MISSING" -eq 0 ] || fail "nothing was written: first what is missing above, then init again"
  # Not to be guessed: without them the file could not name its Gateway or
  # certificate.
  [ -s "$WORK/classes" ] || fail "nothing was written: the cluster did not say which GatewayClass it has"
  if [ "$ISSUER_NEEDED" = yes ] && [ ! -s "$WORK/issuers" ]; then
    fail "nothing was written: the cluster did not say which ClusterIssuer it has"
  fi

  question HOSTNAME_UI "DNS name of the UI" "" is_hostname --hostname
  question HOSTNAME_AGENTS "DNS name the agents connect to" "agents.$HOSTNAME_UI" is_hostname --agents-hostname
  question HOSTNAME_TUNNEL "DNS name of the agents' tunnel" "tunnel.$HOSTNAME_UI" is_hostname --tunnel-hostname
  kept=$(awk -F '\t' -v own="$NAMESPACE" '$2 == own { print $1; exit }' "$WORK/registries")
  question REGISTRY "Namespace of the agents' records on this cluster, one per hub" "${kept:-$NAMESPACE-agents}" is_registry --registry-namespace
  question GATEWAY_CLASS "GatewayClass" "$(only "$WORK/classes")" is_class --gateway-class
  kind=$(awk -F '\t' -v name="$GATEWAY_CLASS" '$1 == name { print $2 }' "$WORK/classes")
  tls=$(awk -F '\t' -v name="$GATEWAY_CLASS" '$1 == name { print $3 }' "$WORK/classes")
  if [ "$kind" = envoy ]; then
    known=$GATEWAY_NAMESPACE
    question GATEWAY_NAMESPACE "Namespace of the Envoy Gateway controller" "" is_label --gateway-namespace
    # One of several: only now it is clear whose version matters.
    if [ -z "$known" ] && [ -s "$WORK/envoy" ]; then
      awk -F '\t' -v name="$GATEWAY_CLASS" '$1 == name' "$WORK/classes" >"$WORK/used"
      check_envoy_gateway
      [ "$MISSING" -eq 0 ] || fail "nothing was written: that Envoy Gateway is too old"
    fi
  fi
  if [ "$ISSUER_NEEDED" = yes ]; then
    question CLUSTER_ISSUER "ClusterIssuer of the UI's certificate" "$(only "$WORK/issuers")" is_issuer --cluster-issuer
  fi
  question OIDC_URL "Identity provider (its issuer URL)" "" discover --oidc-issuer
  question CLIENT_ID "The hub's client there" vorpilot is_text --client-id
  question ADMIN_GROUPS "Groups of VorPilot admins, comma-separated" "" is_groups --admin-groups
  report_scopes

  write_values >"$WORK/file.yaml"
  cat "$WORK/file.yaml" >"$OUTPUT" || fail "cannot write $OUTPUT"
  say "Wrote $OUTPUT. Trying the chart with it, nothing is installed…"
  if ! dry_run "$WORK/file.yaml"; then
    warn "$WHY"
    fail "the chart refuses $OUTPUT; correct it and run: sh vorpilot-server.sh check --values $(word "$OUTPUT")$(own_options)"
  fi
  say "The chart takes it."
  say ""
  print_next
}

main() {
  set -eu
  # A kubectl or helm that speaks another language would not be understood, and
  # awk has to count bytes.
  LC_ALL=C
  export LC_ALL

  COMMAND="${1:-}"
  case "$COMMAND" in
    check | init) shift ;;
    -h | --help | help) usage; exit 0 ;;
    "") usage >&2; exit 2 ;;
    *) die "unknown command $COMMAND: check or init (--help)" ;;
  esac

  OWN_VERSION="$VERSION"
  [ "$OWN_VERSION" != 0.0.0-dev ] || OWN_VERSION=""
  CONTEXT="" NAMESPACE="" RELEASE=vorpilot CHART="$DEFAULT_CHART" CHART_VERSION="$OWN_VERSION"
  VALUES="" OUTPUT=vorpilot-values.yaml FORCE=""
  HOSTNAME_UI="" HOSTNAME_AGENTS="" HOSTNAME_TUNNEL="" REGISTRY="" OIDC_URL="" CLIENT_ID="" ADMIN_GROUPS=""
  GATEWAY_CLASS="" GATEWAY_NAMESPACE="" CLUSTER_ISSUER="" TLS_SECRET=""
  # What the values say; empty or yes without them.
  ISSUER_NEEDED=yes VPA_WANTED="" AGENTS_MODE=""
  MISSING=0 UNKNOWN=0 WHY="" ANSWER="" HUB="" INSTALLED="" INSTALLED_IN=""

  given=" "
  while [ $# -gt 0 ]; do
    option=$1
    case "$option" in
      -h | --help) usage; exit 0 ;;
      --force) [ "$COMMAND" = init ] || die "$COMMAND has no option --force (--help)"; FORCE=1; shift; continue ;;
      --*=*) argument=${option#*=}; option=${option%%=*}; shift ;;
      --*) [ $# -ge 2 ] || die "$option needs a value (--help)"; argument=$2; shift 2 ;;
      *) die "unknown argument $option (--help)" ;;
    esac
    case "$argument" in "" | -*) die "$option needs a value (--help)" ;; esac
    is_text "$argument" || die "$option: $WHY"
    case "$given" in *" $option "*) die "$option is given twice" ;; esac
    given="$given$option "
    # shellcheck disable=SC2034 # OIDC_URL is read by question, by its name
    case "$COMMAND $option" in
      *" --context") CONTEXT=$argument ;;
      *" --namespace") NAMESPACE=$argument ;;
      *" --release") RELEASE=$argument ;;
      *" --chart") CHART=$argument ;;
      *" --version") CHART_VERSION=${argument#v} ;;
      "check --values") VALUES=$argument ;;
      "init --output") OUTPUT=$argument ;;
      "init --hostname") HOSTNAME_UI=$argument ;;
      "init --agents-hostname") HOSTNAME_AGENTS=$argument ;;
      "init --tunnel-hostname") HOSTNAME_TUNNEL=$argument ;;
      "init --registry-namespace") REGISTRY=$argument ;;
      "init --oidc-issuer") OIDC_URL=$argument ;;
      "init --client-id") CLIENT_ID=$argument ;;
      "init --admin-groups") ADMIN_GROUPS=$argument ;;
      "init --gateway-class") GATEWAY_CLASS=$argument ;;
      "init --gateway-namespace") GATEWAY_NAMESPACE=$argument ;;
      "init --cluster-issuer") CLUSTER_ISSUER=$argument ;;
      "init --tls-secret") TLS_SECRET=$argument ;;
      *) die "$COMMAND has no option $option (--help)" ;;
    esac
  done
  [ -z "$NAMESPACE" ] || is_label "$NAMESPACE" || die "--namespace: $WHY"
  is_label "$RELEASE" || die "--release: $WHY"

  WORK=$(mktemp -d "${TMPDIR:-/tmp}/vorpilot-server.XXXXXX") || die "cannot make a temporary directory"
  trap 'rm -rf "$WORK"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  need_tools
  if [ "$COMMAND" = check ]; then run_check; else run_init; fi
}

main "$@"
