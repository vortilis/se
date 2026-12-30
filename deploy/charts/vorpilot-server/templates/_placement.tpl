{{/*
_placement.tpl — where the hub's pods run and what they get on top of the
chart's own settings: the scheduling fields (global `scheduling` and each
component's own) with the chart's default spreads over nodes, the pull Secrets
of every pod (`imagePullSecrets`), each component's
`extraEnv`, and for an Envoy Gateway proxy its replicas, disruption budget and
Service (`envoyService`).
*/}}

{{/*
vorp.podScheduling — nodeSelector, tolerations, affinity,
topologySpreadConstraints and priorityClassName of a pod spec, and the global
`imagePullSecrets` (every pod pulls with them, the Envoy Gateway proxies
included). Args: (list
<component values> <root> [<defaults> [<fields>]]). Per field, the first
non-empty of the component's `scheduling`, the global `scheduling` and the
chart's own default for that component wins; a field is replaced, never merged
(a component's tolerations replace the global ones). The chart's PriorityClass
(priorityClass.create) is every component's default priorityClassName. `fields`
limits the set (an Envoy Gateway proxy pod has no priorityClassName). Renders
nothing when no field is set. Indent with nindent at the pod spec's level.
*/}}
{{- define "vorp.podScheduling" -}}
{{- $component := index . 0 | default dict -}}
{{- $root := index . 1 -}}
{{- $defaults := dict -}}
{{- if gt (len .) 2 }}{{ $defaults = index . 2 }}{{ end -}}
{{- with include "vorp.priorityClassName" $root }}
{{- if not (get $defaults "priorityClassName") }}{{ $defaults = merge (dict "priorityClassName" .) $defaults }}{{ end }}
{{- end -}}
{{- $fields := list "priorityClassName" "nodeSelector" "tolerations" "affinity" "topologySpreadConstraints" -}}
{{- if gt (len .) 3 }}{{ $fields = index . 3 }}{{ end -}}
{{- $own := $component.scheduling | default dict -}}
{{- $global := $root.Values.scheduling | default dict -}}
{{- range $key := $fields }}
{{- $value := get $own $key | default (get $global $key) | default (get $defaults $key) }}
{{- if $value }}
{{- if kindIs "string" $value }}
{{ $key }}: {{ $value | quote }}
{{- else }}
{{ $key }}:
{{- toYaml $value | nindent 2 }}
{{- end }}
{{- end }}
{{- end }}
{{- include "vorp.imagePullSecrets" $root }}
{{- end -}}

{{/*
vorp.imagePullSecrets — the pod spec's imagePullSecrets from the global
`imagePullSecrets`: each a Secret name or {name: …}. Nothing when empty (also
for releases upgraded with --reuse-values from a chart without the key).
*/}}
{{- define "vorp.imagePullSecrets" -}}
{{- $secrets := list -}}
{{- range include "vorp.pullSecretNames" (.Values.imagePullSecrets | default list) | fromJsonArray }}
{{- $secrets = append $secrets (dict "name" .) }}
{{- end }}
{{- with $secrets }}
imagePullSecrets:
{{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/*
vorp.pullSecretNames — the Secret names of a pull Secrets list (each entry a
name or {name: …}), as a JSON array; an entry without a name stops the render.
*/}}
{{- define "vorp.pullSecretNames" -}}
{{- $names := list -}}
{{- range . }}
{{- $name := "" }}
{{- if kindIs "string" . }}{{ $name = . }}{{ else if kindIs "map" . }}{{ $name = get . "name" }}{{ end }}
{{- if not $name }}{{ fail "imagePullSecrets: each entry is a Secret name or {name: <Secret>}" }}{{ end }}
{{- $names = append $names $name }}
{{- end }}
{{- toJson $names -}}
{{- end -}}

{{/*
vorp.priorityClassName — the PriorityClass this chart creates
(priorityClass.create): priorityClass.name when set, else
vorp.priorityClassDecision between <release>-critical and the same name with a
hash of namespace/release (cluster-scoped: two releases of one name in two
namespaces would collide). Empty when the chart creates none (also for releases
upgraded with --reuse-values from a chart without the key).
*/}}
{{- define "vorp.priorityClassName" -}}
{{- $class := .Values.priorityClass | default dict -}}
{{- if $class.create -}}
  {{- if $class.name -}}
    {{- $class.name -}}
  {{- else -}}
    {{- $plain := printf "%s-critical" .Release.Name -}}
    {{- $hashed := include "vorp.clusterScopedName" (list . $plain) -}}
    {{- include "vorp.priorityClassDecision" (dict
          "plain" $plain "hashed" $hashed
          "livePlain" (lookup "scheduling.k8s.io/v1" "PriorityClass" "" $plain)
          "liveHashed" (lookup "scheduling.k8s.io/v1" "PriorityClass" "" $hashed)
          "release" .Release.Name "releaseNamespace" .Release.Namespace) -}}
  {{- end -}}
{{- end -}}
{{- end -}}

{{/* vorp.proxyPodFields — the scheduling fields an Envoy Gateway proxy pod takes. */}}
{{- define "vorp.proxyPodFields" -}}
nodeSelector tolerations affinity topologySpreadConstraints
{{- end -}}

{{/*
vorp.proxyReplicas — an Envoy Gateway proxy's replica count (EnvoyProxy
envoyDeployment.replicas): the component's `replicas`, 2 by default. The proxy
is the whole way in for its Gateway: a single replica takes the hub down with
its pod, and with externalTrafficPolicy Local with its node's load balancer
membership. Unlike the chart's other new keys, a missing one (a release
upgraded with --reuse-values from a chart without it) also gets 2, on purpose:
the single proxy is the outage being fixed, not behavior to keep. Arg: the
component's values.
*/}}
{{- define "vorp.proxyReplicas" -}}
{{- $values := . | default dict -}}
{{- int (default 2 $values.replicas) -}}
{{- end -}}

{{/*
vorp.proxyPlacementDefaults — the chart's own placement of an Envoy Gateway
proxy, as YAML for vorp.podScheduling's defaults (fromYaml): its replicas
spread over nodes, soft so a small cluster still schedules them; a component's
or the global topologySpreadConstraints replace it. Args: (list <root> <Gateway
name>).
*/}}
{{- define "vorp.proxyPlacementDefaults" -}}
{{- $root := index . 0 -}}
topologySpreadConstraints:
- maxSkew: 1
  topologyKey: kubernetes.io/hostname
  whenUnsatisfiable: ScheduleAnyway
  labelSelector:
    matchLabels:
      gateway.envoyproxy.io/owning-gateway-name: {{ index . 1 }}
      gateway.envoyproxy.io/owning-gateway-namespace: {{ $root.Values.namespace }}
{{- end -}}

{{/*
vorp.appSpreadDefaults — the chart's own placement of a component whose
replicas must not share one node (envoy, oauth2-proxy, frontend, the agent
tunnel gateway), as YAML for vorp.podScheduling's defaults (fromYaml): spread
over nodes, soft so a small cluster still schedules them (a disruption budget
covers drains, not a node lost). Arg: the pods' `app` label.
*/}}
{{- define "vorp.appSpreadDefaults" -}}
topologySpreadConstraints:
- maxSkew: 1
  topologyKey: kubernetes.io/hostname
  whenUnsatisfiable: ScheduleAnyway
  labelSelector:
    matchLabels:
      app: {{ . }}
{{- end -}}

{{/*
vorp.proxyDisruptionBudget — EnvoyProxy envoyPDB for more than one replica: a
drain takes the proxies one at a time. One replica gets none, as in
stateless-pdb.yaml: it would protect nothing and block every drain of its
node. AlwaysAllow (through the PDB patch: envoyPDB has no field for it) lets a
drain evict replicas that are not Ready, as stateless-pdb.yaml does. Arg: the
replica count. Indent with nindent under kubernetes:.
*/}}
{{- define "vorp.proxyDisruptionBudget" -}}
{{- if gt (int .) 1 }}
envoyPDB:
  maxUnavailable: 1
  patch:
    type: StrategicMerge
    value:
      spec:
        unhealthyPodEvictionPolicy: AlwaysAllow
{{- end }}
{{- end -}}

{{/*
vorp.extraEnv — a component's `extraEnv` (a list of container env entries),
appended after the chart's own. Indent with nindent at the env list's level.
*/}}
{{- define "vorp.extraEnv" -}}
{{- with .extraEnv }}
{{- toYaml . }}
{{- end }}
{{- end -}}

{{/*
vorp.cidrPattern — an IPv4 or IPv6 CIDR as RE2: dotted quads, or 1–4 hex digits
per group with at most one "::" and at most eight groups (IPv4-embedded IPv6
forms are left out).
*/}}
{{- define "vorp.cidrPattern" -}}
{{- $octet := "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])" -}}
{{- $ipv4 := printf "%s(\\.%s){3}/([0-9]|[12][0-9]|3[0-2])" $octet $octet -}}
{{- $h := "[0-9a-fA-F]{1,4}" -}}
{{- $forms := list
  (printf "(%s:){7}%s" $h $h)
  (printf "(%s:){1,7}:" $h)
  (printf "(%s:){1,6}:%s" $h $h)
  (printf "(%s:){1,5}(:%s){1,2}" $h $h)
  (printf "(%s:){1,4}(:%s){1,3}" $h $h)
  (printf "(%s:){1,3}(:%s){1,4}" $h $h)
  (printf "(%s:){1,2}(:%s){1,5}" $h $h)
  (printf "%s:(:%s){1,6}" $h $h)
  (printf ":((:%s){1,7}|:)" $h) -}}
{{- $ipv6 := printf "(%s)/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8])" (join "|" $forms) -}}
{{- printf "^(%s|%s)$" $ipv4 $ipv6 -}}
{{- end -}}

{{/*
vorp.envoyService — the Service of an Envoy Gateway proxy (EnvoyProxy
spec.provider.kubernetes.envoyService): loadBalancerIP,
loadBalancerSourceRanges, externalTrafficPolicy and annotations of
`envoyService`. A Gateway's `addresses` become Service externalIPs, which
clusters with DenyServiceExternalIPs (GKE) refuse; loadBalancerIP pins the
address there. externalTrafficPolicy is Cluster unless set (also when the key
is missing, as for the replicas): every node is a load balancer backend, so the
hub does not hang on which nodes run a proxy replica or stay in the load
balancer. Envoy Gateway's own default, Local, keeps the client's address
(shown only as a kubectl token's last-used address and in the proxy's access
log) but leaves the nodes with a replica as the only backends. Always renders.
loadBalancerSourceRanges is checked as Envoy Gateway 1.10 checks it at
admission (at most 64 entries, each a CIDR): its refusal rejects the whole
EnvoyProxy, and the proxy would lose its name, placement and address with it.
Argument: list of the values key (for errors) and the envoyService dict.
Indent with nindent under kubernetes:.
*/}}
{{- define "vorp.envoyService" -}}
{{- $key := index . 0 -}}
{{- $service := index . 1 | default dict -}}
{{- $ranges := $service.loadBalancerSourceRanges | default list -}}
{{- if gt (len $ranges) 64 -}}
{{- fail (printf "%s.loadBalancerSourceRanges takes at most 64 entries (Envoy Gateway refuses more), got %d" $key (len $ranges)) -}}
{{- end -}}
{{- $cidr := include "vorp.cidrPattern" . -}}
{{- range $ranges -}}
{{- if not (regexMatch $cidr (toString .)) -}}
{{- fail (printf "%s.loadBalancerSourceRanges: %q is not a CIDR (e.g. 203.0.113.0/24)" $key (toString .)) -}}
{{- end -}}
{{- end -}}
envoyService:
  externalTrafficPolicy: {{ $service.externalTrafficPolicy | default "Cluster" }}
  {{- with $service.loadBalancerIP }}
  loadBalancerIP: {{ . | quote }}
  {{- end }}
  {{- with $service.loadBalancerSourceRanges }}
  loadBalancerSourceRanges:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with $service.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end -}}
