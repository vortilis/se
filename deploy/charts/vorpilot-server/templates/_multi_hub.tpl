{{- /*
_multi_hub.tpl: what lets several hubs share one cluster — names of
cluster-scoped objects that differ between releases (fingerprint RBAC,
PriorityClass), the CRDs the hub renders or leaves to another release
(vorp.crdDecision, vorp.hubCRD; definitions in _crds.tpl from vorpilot-crds),
and the registry namespace guard. Decisions take the looked-up objects as
arguments, so tests can feed them without a cluster; the lookups themselves
return nothing under helm template and client-side dry runs, where the pods'
own start checks (registry_owner.go, hubcrds) are the guard.
*/ -}}

{{/* The tunnel gateway's probe port; an old --reuse-values release lacks
     the key, so the default applies. */}}
{{- define "vorp.agentGatewayHealthPort" -}}
{{- dig "healthPort" 8081 .Values.agents.gateway | int -}}
{{- end -}}

{{/* A cluster-scoped name unique to this release: (list root base) →
     <base>-<8 hex of namespace/release>. Releases of the same name in two
     namespaces get different names; the hash keeps it within name limits. */}}
{{- define "vorp.clusterScopedName" -}}
{{- $root := index . 0 -}}
{{- printf "%s-%s" (index . 1) (sha256sum (printf "%s/%s" $root.Values.namespace $root.Release.Name) | trunc 8) -}}
{{- end -}}

{{/* "true" when the live object's Helm annotations name this release:
     (dict "live" <object> "release" "releaseNamespace"). */}}
{{- define "vorp.ownedByRelease" -}}
{{- $annotations := dig "metadata" "annotations" (dict) (.live | default dict) -}}
{{- if and (eq (toString (get $annotations "meta.helm.sh/release-name")) .release)
           (eq (toString (get $annotations "meta.helm.sh/release-namespace")) .releaseNamespace) -}}
true
{{- end -}}
{{- end -}}

{{/* The PriorityClass name: the hashed one once this release has it; else the
     plain <release>-critical, free or this release's — so an installed hub
     keeps its class: a new name would restart every Pod of the hub, Envoy and
     oauth2-proxy too, whose images do not change with a release; else (the
     plain name is another release's) the hashed one. Args (dict): plain,
     hashed, livePlain, liveHashed (empty: none, or no cluster), release,
     releaseNamespace. */}}
{{- define "vorp.priorityClassDecision" -}}
{{- $owner := dict "release" .release "releaseNamespace" .releaseNamespace -}}
{{- if and .liveHashed (include "vorp.ownedByRelease" (merge (dict "live" .liveHashed) $owner)) -}}
{{- .hashed -}}
{{- else if or (not .livePlain) (include "vorp.ownedByRelease" (merge (dict "live" .livePlain) $owner)) -}}
{{- .plain -}}
{{- else -}}
{{- .hashed -}}
{{- end -}}
{{- end -}}

{{/* The ClusterRole and ClusterRoleBinding of one hub component:
     <release>-<component>-fingerprint-<hash>, (list root component). */}}
{{- define "vorp.fingerprintRBACName" -}}
{{- $root := index . 0 -}}
{{- include "vorp.clusterScopedName" (list $root (printf "%s-%s-fingerprint" $root.Release.Name (index . 1))) -}}
{{- end -}}

{{/* The tunnel gateway's ClusterRole and ClusterRoleBinding. */}}
{{- define "vorp.tunnelGatewayClusterRBACName" -}}
{{- include "vorp.clusterScopedName" (list . "scout-tunnel-gateway") -}}
{{- end -}}

{{/* Registry namespace verdict: "" when this hub may use the namespace, else
     why not. Args (dict):
       registry, hub          the registry namespace and this hub's namespace;
       recorded               the owner record exists;
       owner                  its hub-namespace ("" when it names none);
       bindings               the registry namespace's RoleBindings (items);
       liveGateways           namespace → true where the gateway SA exists;
       registryIsHub          the registry namespace holds another hub's Scout.
     The same rules as the gateway's (registry_owner.go): a record decides,
     one naming no hub counts as another's; without a record, a binding of
     another hub's gateway does, unless its ServiceAccount is gone (its
     namespace was deleted without helm uninstall). */}}
{{- define "vorp.registryOwnerVerdict" -}}
{{- $registry := .registry -}}
{{- $hub := .hub -}}
{{- $own := "set agents.registry.namespace to a namespace of this hub's own, or, when this hub takes the registry over on purpose," -}}
{{- if .registryIsHub -}}
  {{- printf "agents.registry.namespace %s is another hub's namespace: its Role would give this hub's gateway that hub's Secrets; choose a namespace for this hub's registry alone" $registry -}}
{{- else if .recorded -}}
  {{- if ne .owner $hub -}}
    {{- printf "registry namespace %s belongs to the hub in namespace %s (ConfigMap %s/vorpilot-registry-owner): %s delete ConfigMap %s/vorpilot-registry-owner" $registry (.owner | default "(none recorded)") $registry $own $registry -}}
  {{- end -}}
{{- else -}}
  {{- $found := "" -}}
  {{- range $binding := .bindings -}}
    {{- range $subject := (default (list) $binding.subjects) -}}
      {{- if and (not $found) (eq (toString $subject.kind) "ServiceAccount") (eq (toString $subject.name) "scout-tunnel-gateway") $subject.namespace (ne $subject.namespace $hub) (hasKey $.liveGateways $subject.namespace) -}}
        {{- $found = printf "registry namespace %s belongs to the hub in namespace %s (RoleBinding %s/%s): %s uninstall the hub in namespace %s, or delete RoleBinding %s/%s" $registry $subject.namespace $registry $binding.metadata.name $own $subject.namespace $registry $binding.metadata.name -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $found -}}
{{- end -}}
{{- end -}}

{{/* What to do with one CRD this chart's flags ask for: "render", "skip" or
     "fail: <why>". Args (dict):
       name      the CRD;
       required  the schema revision this chart needs (int);
       live      the CRD in the cluster (empty: none, or no cluster);
       release, releaseNamespace  this release;
       chartVersion  this chart's version, for the command in the failure.
     Ours (Helm's ownership annotations name this release): render, unless
     the cluster already runs a newer revision — a hub taken back to an older
     version with helm upgrade --version leaves the newer schema in place,
     which it can use (schemas only grow), and helm.sh/resource-policy keeps
     the CRD. helm rollback renders nothing: it applies the release's stored
     manifest, older schema included. Another release's, or
     no release's: skip — it is that owner's to upgrade — and fail when its
     revision is lower than this chart needs, before any rollout. Without the
     revision annotation (installed before it existed) the hub's pods check
     the schema itself. */}}
{{- define "vorp.crdDecision" -}}
{{- $live := .live | default dict -}}
{{- if not $live -}}
render
{{- else -}}
  {{- $annotations := dig "metadata" "annotations" (dict) $live -}}
  {{- $owner := toString (get $annotations "meta.helm.sh/release-name") -}}
  {{- $ownerNamespace := toString (get $annotations "meta.helm.sh/release-namespace") -}}
  {{- $revisionText := toString (get $annotations "vortilis.com/schema-revision") -}}
  {{- $known := regexMatch "^[0-9]+$" $revisionText -}}
  {{- $revision := int (default "0" $revisionText) -}}
  {{- if and (eq $owner .release) (eq $ownerNamespace .releaseNamespace) -}}
    {{- if and $known (gt $revision (int .required)) -}}skip{{- else -}}render{{- end -}}
  {{- else if and $known (lt $revision (int .required)) -}}
    {{- $holder := ternary (printf "release %s in namespace %s" $owner $ownerNamespace) "no Helm release" (ne $owner "") -}}
fail: CRD {{ .name }} belongs to {{ $holder }} at schema revision {{ $revision }}; this hub needs {{ .required }}. Upgrade that release first ({{ "helm upgrade vorpilot-crds" }} if it is vorpilot-crds), or let vorpilot-crds take the CRDs over: {{ "helm install vorpilot-crds oci://ghcr.io/vortilis/charts/vorpilot-crds" }} --version {{ .chartVersion }} --namespace vorpilot-crds --create-namespace --take-ownership (Helm 3.17 or later)
  {{- else -}}
skip
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* One hub CRD, when this chart's flags ask for it: (dict "root" .
     "name" <CRD> "template" <vorpilot-crds template> "app" <app label>).
     Renders the shared definition with this chart's labels when
     vorp.crdDecision says so. */}}
{{- define "vorp.hubCRD" -}}
{{- $root := .root -}}
{{- $decision := include "vorp.crdDecision" (dict
      "name" .name
      "required" (int (include "vorpilot-crds.revision" .name))
      "live" (lookup "apiextensions.k8s.io/v1" "CustomResourceDefinition" "" .name)
      "release" $root.Release.Name "releaseNamespace" $root.Release.Namespace
      "chartVersion" $root.Chart.Version) -}}
{{- if hasPrefix "fail: " $decision -}}
  {{- fail (trimPrefix "fail: " $decision) -}}
{{- else if eq $decision "render" -}}
  {{- $labels := include "vorp.labels" $root | fromYaml -}}
  {{- /* No trim after: the separator must start a line of its own. */}}
  {{- $_ := set $labels "app" .app }}
---
{{ include .template (dict "labels" $labels) }}
{{- end -}}
{{- end -}}

{{/* Fails the render when the registry namespace is another hub's: one hub
     per registry namespace. Only where lookup reaches a cluster. */}}
{{- define "vorp.validateRegistryOwner" -}}
{{- if eq (include "vorp.agentsEnabled" .) "true" -}}
  {{- $registry := .Values.agents.registry.namespace -}}
  {{- $record := lookup "v1" "ConfigMap" $registry "vorpilot-registry-owner" -}}
  {{- $bindings := dig "items" (list) (lookup "rbac.authorization.k8s.io/v1" "RoleBinding" $registry "") -}}
  {{- $live := dict -}}
  {{- range $binding := $bindings -}}
    {{- range $subject := (default (list) $binding.subjects) -}}
      {{- if and (eq (toString $subject.kind) "ServiceAccount") (eq (toString $subject.name) "scout-tunnel-gateway") $subject.namespace (ne $subject.namespace $.Values.namespace) -}}
        {{- if lookup "v1" "ServiceAccount" $subject.namespace "scout-tunnel-gateway" -}}
          {{- $_ := set $live $subject.namespace true -}}
        {{- end -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- $registryIsHub := and (ne $registry .Values.namespace) (lookup "v1" "ServiceAccount" $registry "scout") -}}
  {{- $verdict := include "vorp.registryOwnerVerdict" (dict
        "registry" $registry "hub" .Values.namespace
        "recorded" (not (empty $record))
        "owner" (dig "data" "hub-namespace" "" ($record | default dict))
        "bindings" $bindings "liveGateways" $live
        "registryIsHub" (not (empty $registryIsHub))) -}}
  {{- if $verdict -}}
    {{- fail $verdict -}}
  {{- end -}}
{{- end -}}
{{- end -}}
