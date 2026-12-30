{{- define "vorp.labels" -}}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: vorp
{{- end -}}

{{/*
VerticalPodAutoscaler for one Deployment. Include it from the Deployment's own
template, inside the same render guard, so a VPA never exists without its
target (kubectl access and agents can be off).
Args (dict):
  root      chart root context
  name      target Deployment name; also the VPA name
  namespace target Deployment namespace
  config    component block: enabled, minAllowed, maxAllowed
  enabled   optional override of config.enabled (scout: autoscaling.mode)
Rendering requires the autoscaling.k8s.io/v1 CRDs; there is deliberately no
Capabilities probe, so `helm template`/`lint` stay offline-capable and a
cluster without VPA fails the install loudly instead of silently skipping.
*/}}
{{- define "vorp.vpa" -}}
{{- $root := .root -}}
{{- $config := .config -}}
{{- $enabled := $config.enabled -}}
{{- if hasKey . "enabled" -}}{{- $enabled = .enabled -}}{{- end -}}
{{- if and $root.Values.vpa.enabled $enabled }}
---
apiVersion: autoscaling.k8s.io/v1
kind: VerticalPodAutoscaler
metadata:
  name: {{ .name }}
  namespace: {{ .namespace }}
  labels:
    {{- include "vorp.labels" $root | nindent 4 }}
spec:
  targetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: {{ .name }}
  updatePolicy:
    updateMode: {{ $root.Values.vpa.updateMode }}
  resourcePolicy:
    containerPolicies:
    - containerName: "*"
      controlledValues: {{ $root.Values.vpa.controlledValues }}
      {{- with $config.minAllowed }}
      minAllowed:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $config.maxAllowed }}
      maxAllowed:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- end }}
{{- end -}}

{{/*
Envoy Gateway names proxy Deployments envoy-<ns>-<gateway>-<hash> unless an
EnvoyProxy pins the name. The pinned name drops the hash so a VPA can target
it. Preserve existing names for short namespaces; for long namespaces retain
the Gateway suffix and hash the full namespace to keep both proxies distinct.
*/}}
{{- define "vorp.gatewayProxyName" -}}
{{- if lt (len .Values.namespace) 56 -}}
{{- printf "envoy-%s-vorp-gateway" .Values.namespace | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "envoy-%s-%s-vorp-gateway" (.Values.namespace | trunc 32 | trimSuffix "-") (.Values.namespace | sha256sum | trunc 10) -}}
{{- end -}}
{{- end -}}

{{/* Stable proxy name for the isolated agent TLS passthrough Gateway. */}}
{{- define "vorp.agentIngressProxyName" -}}
{{- if lt (len .Values.namespace) 56 -}}
{{- printf "envoy-%s-agent-gateway" .Values.namespace | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "envoy-%s-%s-agent-gateway" (.Values.namespace | trunc 32 | trimSuffix "-") (.Values.namespace | sha256sum | trunc 10) -}}
{{- end -}}
{{- end -}}

{{/* Server name on the gateway certificate used by agent bootstrap/tunnel TLS. */}}
{{- define "vorp.agentGatewayServerName" -}}
{{- default (include "vorp.tunnelGatewayServerName" .) .Values.agents.gateway.tls.agentServerName -}}
{{- end -}}

{{/*
Image reference of an image block: repository:tag, plus @digest when the
operator sets one. An empty tag means the chart's appVersion — chart version X
runs the images tagged X.
Args (list): image block, chart root.
*/}}
{{- define "vorp.image" -}}
{{- $image := index . 0 -}}
{{- $reference := printf "%s:%s" $image.repository (include "vorp.imageTag" .) -}}
{{- if $image.digest -}}
{{- printf "%s@%s" $reference $image.digest -}}
{{- else -}}
{{- $reference -}}
{{- end -}}
{{- end -}}

{{/* Effective tag of an image block. Args (list): image block, chart root. */}}
{{- define "vorp.imageTag" -}}
{{- default (index . 1).Chart.AppVersion (index . 0).tag | toString -}}
{{- end -}}

{{/* Port of the hub's public address. The browser's address is known only from
     oauth2Proxy.config.redirectUrl: gateway.listenerPort is the controller's
     own port, not the one published. A redirect to another host says nothing
     about this one's port: 443. */}}
{{- define "vorp.publicPort" -}}
{{- $url := urlParse (default "" .Values.oauth2Proxy.config.redirectUrl | toString) -}}
{{- $port := "" -}}
{{- if and (eq (lower $url.scheme) "https") (eq (lower $url.hostname) (lower .Values.gateway.hostname)) -}}
{{- $port = regexFind ":[0-9]+$" $url.host | trimPrefix ":" -}}
{{- end -}}
{{- default "443" $port -}}
{{- end -}}

{{/* The dedicated port-forward runtime, scout-pf: always on, vorp.validate refuses false. */}}
{{- define "vorp.portForwardEnabled" -}}
{{- .Values.scout.portForward.enabled -}}
{{- end -}}

{{/* The main Scout's health server port (/readyz/leader, which Envoy's health
     check reads to find the leader); old --reuse-values releases lack the key,
     so the default applies. */}}
{{- define "vorp.scoutHealthPort" -}}
{{- default 8081 .Values.scout.healthPort -}}
{{- end -}}

{{/* scout-pf's readiness port; old --reuse-values releases lack it, so the default applies. */}}
{{- define "vorp.portForwardHealthPort" -}}
{{- default 8081 .Values.scout.portForward.healthPort -}}
{{- end -}}

{{/* Old --reuse-values releases omit limits, or the connection limit added later;
     retain Scout's 256/16/32 defaults. */}}
{{- define "vorp.portForwardLimits" -}}
{{- $raw := .Values.scout.portForward.limits | default (dict) -}}
{{- $maxRemote := int (dig "maxRemoteSessions" 256 $raw) -}}
{{- $maxOwner := int (dig "maxSessionsPerOwner" 16 $raw) -}}
{{- $maxConnections := int (dig "maxConnectionsPerSession" 32 $raw) -}}
{{- if or (lt $maxRemote 1) (gt $maxRemote 65536) -}}
  {{- fail "scout.portForward.limits.maxRemoteSessions must be between 1 and 65536" -}}
{{- end -}}
{{- if or (lt $maxOwner 1) (gt $maxOwner $maxRemote) -}}
  {{- fail "scout.portForward.limits.maxSessionsPerOwner must not exceed maxRemoteSessions and must be positive" -}}
{{- end -}}
{{- if or (lt $maxConnections 1) (gt $maxConnections 1024) -}}
  {{- fail "scout.portForward.limits.maxConnectionsPerSession must be between 1 and 1024" -}}
{{- end -}}
{{- dict "maxRemoteSessions" $maxRemote "maxSessionsPerOwner" $maxOwner "maxConnectionsPerSession" $maxConnections | toJson -}}
{{- end -}}

{{/*
kubectl access through the hub. Releases upgraded with --reuse-values from a
chart without the kubeAccess block render it off.
*/}}
{{- define "vorp.kubeAccessEnabled" -}}
{{- dig "enabled" false (.Values.scout.kubeAccess | default dict) -}}
{{- end -}}

{{/*
UserGroups (identity.vortilis.com): users' groups from the admin's
reconciler, for the whole hub (the UI and kubectl). Off for a release without
the block (--reuse-values).
*/}}
{{- define "vorp.userGroups" -}}
{{- dig "enabled" false (.Values.scout.userGroups | default dict) -}}
{{- end -}}

{{/* The UserGroups CRD: with UserGroups on, unless another release creates it. */}}
{{- define "vorp.userGroupsCRD" -}}
{{- $raw := .Values.scout.userGroups | default (dict) -}}
{{- and (eq (include "vorp.userGroups" .) "true") (dig "crd" "create" true $raw) -}}
{{- end -}}

{{/* One kubeAccess setting with its default. Args (list): root, key path..., default.
     An absent, null or non-map step on the path gives the default: a release
     upgraded with --reuse-values from a chart without the block has none of
     these keys. A flag, not $value = nil: Go templates refuse a literal nil.
     Numbers from a values file arrive as float64 and would print as 1e+06 from
     a million on, so they are printed as integers (every number here is one). */}}
{{- define "vorp.kubeAccess" -}}
{{- $root := index . 0 -}}
{{- $raw := $root.Values.scout.kubeAccess | default (dict) -}}
{{- $keys := slice . 1 (sub (len .) 1) -}}
{{- $default := last . -}}
{{- $value := $raw -}}
{{- $missing := false -}}
{{- range $keys -}}
{{- if and (not $missing) (kindIs "map" $value) (hasKey $value .) -}}{{- $value = index $value . -}}{{- else -}}{{- $missing = true -}}{{- end -}}
{{- end -}}
{{- if or $missing (kindIs "invalid" $value) -}}{{- $default -}}{{- else if kindIs "float64" $value -}}{{- printf "%.0f" $value -}}{{- else -}}{{- $value -}}{{- end -}}
{{- end -}}

{{/*
Env of a dedicated consumer of the agent registry (scout-pf, scout-kube-proxy):
the replica-local remote-cluster provider over the tunnel gateway. Its dials
try the ready gateway replicas in turn. Render only with agents enabled.
*/}}
{{- define "vorp.agentConsumerEnv" -}}
- name: SCOUT_AGENT_ENROLLMENT_ENABLED
  value: "true"
- name: SCOUT_AGENT_REGISTRY_ADDRESS
  value: {{ printf "scout-tunnel-gateway.%s.svc:%v" .Values.namespace .Values.agents.gateway.port | quote }}
- name: SCOUT_AGENT_REGISTRY_SERVER_NAME
  value: {{ include "vorp.tunnelGatewayServerName" . | quote }}
- name: SCOUT_AGENT_REGISTRY_CA_FILE
  value: /etc/scout/registry-client/ca.crt
- name: SCOUT_AGENT_REGISTRY_CLIENT_CERT_FILE
  value: /etc/scout/registry-client/tls.crt
- name: SCOUT_AGENT_REGISTRY_CLIENT_KEY_FILE
  value: /etc/scout/registry-client/tls.key
- name: SCOUT_AGENT_REGISTRY_RPC_TIMEOUT
  value: {{ .Values.agents.gateway.enrollment.registryRpcTimeout | quote }}
- name: SCOUT_AGENT_ACCESS_CACHE_CAPACITY
  value: {{ .Values.agents.gateway.enrollment.accessCacheCapacity | quote }}
- name: SCOUT_AGENT_ACCESS_WATCH_RETRY_DELAY
  value: {{ .Values.agents.gateway.enrollment.accessWatchRetryDelay | quote }}
- name: SCOUT_AGENT_ACCESS_WATCH_RETRY_MAX_DELAY
  value: {{ .Values.agents.gateway.enrollment.accessWatchRetryMaxDelay | default "15s" | quote }}
- name: SCOUT_AGENT_CREDENTIAL_RECONCILE_RETRY_DELAY
  value: {{ .Values.agents.gateway.enrollment.credentialReconcileRetryDelay | default "2s" | quote }}
- name: SCOUT_AGENT_CREDENTIAL_INFORMER_REFRESH_TIMEOUT
  value: {{ .Values.agents.gateway.enrollment.credentialInformerRefreshTimeout | default "15s" | quote }}
- name: SCOUT_AGENT_CREDENTIAL_SESSION_CLOSE_TIMEOUT
  value: {{ .Values.agents.gateway.enrollment.credentialSessionCloseTimeout | default "5s" | quote }}
- name: SCOUT_AGENT_TUNNEL_ENABLED
  value: {{ include "vorp.agentTunnel" (list . "enabled") | quote }}
- name: SCOUT_AGENT_TUNNEL_ADDRESS
  value: {{ printf "scout-tunnel-gateway.%s.svc:%s" .Values.namespace (include "vorp.agentTunnel" (list . "scoutPort")) | quote }}
- name: SCOUT_AGENT_TUNNEL_SERVER_NAME
  value: {{ include "vorp.tunnelGatewayServerName" . | quote }}
- name: SCOUT_AGENT_TUNNEL_CONNECT_TIMEOUT
  value: {{ include "vorp.agentTunnel" (list . "connectTimeout") | quote }}
- name: SCOUT_AGENT_TUNNEL_MAX_CONNECTIONS
  value: {{ include "vorp.agentTunnel" (list . "maxConnections") | quote }}
- name: SCOUT_AGENT_TUNNEL_STREAM_WINDOW
  value: {{ include "vorp.agentTunnel" (list . "streamWindow") | quote }}
- name: SCOUT_AGENT_TUNNEL_REPLICAS_ADDRESS
  value: {{ printf "scout-tunnel-gateway-replicas.%s.svc:%s" .Values.namespace (include "vorp.agentTunnel" (list . "scoutPort")) | quote }}
{{- end -}}

{{/*
Volume of the registry client identity (mTLS to the tunnel gateway) for a
dedicated consumer. Render only with agents enabled.
*/}}
{{- define "vorp.registryClientVolume" -}}
- name: registry-client
  projected:
    sources:
    - secret:
        name: {{ .Values.agents.gateway.tls.clientSecretName }}
        items:
        - key: tls.crt
          path: tls.crt
        - key: tls.key
          path: tls.key
    - secret:
        name: {{ .Values.agents.gateway.tls.caSecretName }}
        items:
        - key: {{ .Values.agents.gateway.tls.caKey }}
          path: ca.crt
{{- end -}}

{{/* Agent registry is opt-in. */}}
{{- define "vorp.agentsEnabled" -}}
{{- .Values.agents.enabled -}}
{{- end -}}

{{/* Enrollment tokens made outside the hub; off for a release without the
     block (--reuse-values). */}}
{{- define "vorp.enrollmentRequestsEnabled" -}}
{{- $requests := .Values.agents.gateway.enrollment.requests | default dict -}}
{{- and (eq (include "vorp.agentsEnabled" .) "true") (dig "enabled" false $requests) -}}
{{- end -}}

{{/* Older releases may not have ingress values under --reuse-values. */}}
{{- define "vorp.agentIngressEnabled" -}}
{{- and (eq (include "vorp.agentsEnabled" .) "true") (dig "ingress" "enabled" false .Values.agents.gateway) -}}
{{- end -}}

{{/* Envoy Gateway-specific resources (EnvoyProxy, policies, proxy VPAs).
     Releases upgraded with --reuse-values lack the key: on, as before. */}}
{{- define "vorp.envoyGatewayEnabled" -}}
{{- dig "envoyGateway" "enabled" true .Values.gateway -}}
{{- end -}}

{{/* A gateway.flowControl quantity (N, NKi or NMi bytes, the schema's forms)
     checked against Envoy's range for it and returned unchanged. Envoy
     Gateway rejects a policy with a value outside the range as a whole — the
     connection limit of the same policy would silently go with it — so the
     chart fails instead. Argument: list of the key path, the value, and
     "window" (65535..2^31-1 bytes) or "buffer" (1..2^32-1 bytes). */}}
{{- define "vorp.flowControlQuantity" -}}
{{- $path := index . 0 -}}
{{- $value := toString (index . 1) -}}
{{- $bytes := 0 -}}
{{- if hasSuffix "Mi" $value -}}
{{- $bytes = mul (int64 (trimSuffix "Mi" $value)) 1048576 -}}
{{- else if hasSuffix "Ki" $value -}}
{{- $bytes = mul (int64 (trimSuffix "Ki" $value)) 1024 -}}
{{- else -}}
{{- $bytes = int64 $value -}}
{{- end -}}
{{- if eq (index . 2) "window" -}}
{{- if or (lt $bytes 65535) (gt $bytes 2147483647) -}}
{{- fail (printf "%s must be a window between 65535 bytes and 2047Mi, got %s" $path $value) -}}
{{- end -}}
{{- else if or (lt $bytes 1) (gt $bytes 4294967295) -}}
{{- fail (printf "%s must be a buffer between 1 byte and 4095Mi, got %s" $path $value) -}}
{{- end -}}
{{- $value -}}
{{- end -}}

{{/* Agent ingress through a Gateway API Gateway and TLSRoutes — the mode
     releases without the key keep. */}}
{{- define "vorp.agentGatewayIngress" -}}
{{- and (eq (include "vorp.agentIngressEnabled" .) "true") (eq (dig "ingress" "mode" "gateway" .Values.agents.gateway) "gateway") -}}
{{- end -}}

{{/* A Gateway API Duration ("30s", "1m30s", "500ms": the form of Envoy
     Gateway's fields) in milliseconds; anything else fails naming the key.
     Argument: list of the key path and the value. */}}
{{- define "vorp.durationMs" -}}
{{- $path := index . 0 -}}
{{- $value := toString (index . 1) -}}
{{- if not (regexMatch "^([0-9]{1,5}(h|m|s|ms)){1,4}$" $value) -}}
{{- fail (printf "%s must be a duration such as 30s or 1m, got %q" $path $value) -}}
{{- end -}}
{{- $units := dict "h" 3600000 "m" 60000 "s" 1000 "ms" 1 -}}
{{- $total := 0 -}}
{{- /* ms before m: RE2 takes the first alternative that matches. */ -}}
{{- range regexFindAll "[0-9]+(ms|h|m|s)" $value -1 -}}
{{- /* atoi, not int: int reads a leading zero as octal ("030s" → 24 s). */ -}}
{{- $total = add $total (mul (regexFind "^[0-9]+" . | atoi) (get $units (regexReplaceAll "^[0-9]+" . ""))) -}}
{{- end -}}
{{- $total -}}
{{- end -}}

{{/* gateway.clientKeepalive as YAML ({interval, timeout}), empty when off or
     without Envoy Gateway. Envoy Gateway refuses a timeout that is not below
     the interval, so the chart fails on it. Read with dig: releases upgraded
     with --reuse-values from before the block keep it on with the defaults. */}}
{{- define "vorp.clientKeepalive" -}}
{{- $keepalive := default dict .Values.gateway.clientKeepalive -}}
{{- if and (eq (include "vorp.envoyGatewayEnabled" .) "true") (dig "enabled" true $keepalive) -}}
{{- $interval := dig "interval" "30s" $keepalive -}}
{{- $timeout := dig "timeout" "29s" $keepalive -}}
{{- $intervalMs := include "vorp.durationMs" (list "gateway.clientKeepalive.interval" $interval) | int -}}
{{- $timeoutMs := include "vorp.durationMs" (list "gateway.clientKeepalive.timeout" $timeout) | int -}}
{{- if ge $timeoutMs $intervalMs -}}
{{- fail (printf "gateway.clientKeepalive.timeout (%s) must be below its interval (%s): Envoy Gateway refuses the policy otherwise. Values of an older chart (helm upgrade --reuse-values) carry 30s/30s: set the timeout to 29s" $timeout $interval) -}}
{{- end -}}
interval: {{ $interval | quote }}
timeout: {{ $timeout | quote }}
{{- end -}}
{{- end -}}

{{/* TLSRoute apiVersion: v1, Gateway API 1.5+ (Envoy Gateway 1.8+); its
     standard channel serves nothing else. A cluster that serves only v1alpha2
     (Gateway API 1.4, Envoy Gateway 1.7) fails with what to upgrade; a render
     without a cluster sees neither and gets v1. agents.gateway.ingress.
     tlsRouteApiVersion of an older chart is accepted only as v1. */}}
{{- define "vorp.tlsRouteApiVersion" -}}
{{- $pinned := dig "ingress" "tlsRouteApiVersion" "" .Values.agents.gateway -}}
{{- if and $pinned (ne (toString $pinned) "v1") -}}
{{- fail (printf "agents.gateway.ingress.tlsRouteApiVersion %q is no longer supported: TLSRoute is v1 (Gateway API 1.5 or later, Envoy Gateway 1.9 or later); remove the key" (toString $pinned)) -}}
{{- end -}}
{{- if and (.Capabilities.APIVersions.Has "gateway.networking.k8s.io/v1alpha2/TLSRoute") (not (.Capabilities.APIVersions.Has "gateway.networking.k8s.io/v1/TLSRoute")) -}}
{{- fail "this cluster serves TLSRoute v1alpha2 only (Gateway API 1.4): the agent Gateway needs TLSRoute v1 — upgrade Envoy Gateway to 1.9 or later (its Gateway API CRDs included), or use agents.gateway.ingress.mode=loadBalancer" -}}
{{- end -}}
gateway.networking.k8s.io/v1
{{- end -}}

{{/* Agent ingress through the chart's own LoadBalancer Services. */}}
{{- define "vorp.agentLoadBalancerIngress" -}}
{{- and (eq (include "vorp.agentIngressEnabled" .) "true") (eq (dig "ingress" "mode" "gateway" .Values.agents.gateway) "loadBalancer") -}}
{{- end -}}

{{/*
spec.infrastructure and spec.addresses of a chart Gateway: the operator's
standard fields, plus the EnvoyProxy reference when Envoy Gateway is on.
Args (dict): root, values (the gateway's values block), envoyProxy (name).
*/}}
{{- define "vorp.gatewayInfrastructure" -}}
{{- $root := .root -}}
{{- $infrastructure := default (dict) (dig "infrastructure" (dict) .values) -}}
{{- $spec := dict -}}
{{- with $infrastructure.annotations }}{{ $_ := set $spec "annotations" . }}{{ end -}}
{{- with $infrastructure.labels }}{{ $_ := set $spec "labels" . }}{{ end -}}
{{- if eq (include "vorp.envoyGatewayEnabled" $root) "true" -}}
{{- $_ := set $spec "parametersRef" (dict "group" "gateway.envoyproxy.io" "kind" "EnvoyProxy" "name" .envoyProxy) -}}
{{- end -}}
{{- with $spec }}
infrastructure:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with (dig "addresses" (list) .values) }}
addresses:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* Secret oauth2-proxy reads the client and cookie secrets from. */}}
{{- define "vorp.oauth2ProxySecretName" -}}
{{- default "oauth2-proxy-credentials" .Values.oauth2Proxy.existingSecret -}}
{{- end -}}

{{/* Every oauth2-proxy flag the chart sets (or may set); oauth2Proxy.extraArgs
     must not repeat one — a second value would silently win or merge. */}}
{{- define "vorp.oauth2ProxyChartFlags" -}}
{{- list "--http-address" "--provider" "--client-id" "--client-secret" "--cookie-secret"
  "--cookie-secure" "--cookie-refresh" "--cookie-samesite" "--cookie-csrf-per-request"
  "--cookie-csrf-expire" "--oidc-issuer-url" "--skip-oidc-discovery" "--login-url"
  "--redeem-url" "--oidc-jwks-url" "--oidc-email-claim" "--oidc-groups-claim"
  "--redirect-url" "--scope" "--upstream" "--set-xauthrequest" "--pass-access-token"
  "--set-authorization-header" "--skip-provider-button" "--approval-prompt"
  "--email-domain" "--reverse-proxy" "--silence-ping-logging" "--request-logging" "--use-system-trust-store" "--provider-ca-file"
  "--ssl-insecure-skip-verify" "--custom-templates-dir" "--api-route" "--allowed-group"
  "--metrics-address"
  | toJson -}}
{{- end -}}

{{/* Agent tunnel connections one gateway replica accepts at once. */}}
{{- define "vorp.agentTunnelCapacity" -}}
{{- int (include "vorp.agentTunnel" (list . "maxAgentConnections")) -}}
{{- end -}}

{{/* One agents.gateway.tunnel key, or its default. The block is optional in
     the schema: a release upgraded with --reuse-values from a chart with the
     former agents.gateway.anp has none, and vorp.validateAgentTunnel must get
     to say so before a schema error would. */}}
{{- define "vorp.agentTunnel" -}}
{{- $root := index . 0 -}}
{{- $key := index . 1 -}}
{{- $defaults := dict
  "enabled" true "agentPort" 50057 "scoutPort" 50055 "maxConnections" 4096
  "maxAgentConnections" 5120 "connectTimeout" "10s" "drainTimeout" "60s"
  "streamWindow" 1048576 "maxStreamsPerAgentConnection" 512
  "maxStreamsPerReplica" 8192 "stalledReaderTimeout" "30m" "dialAckTimeout" "5s" -}}
{{- $tunnel := default dict (dig "tunnel" dict $root.Values.agents.gateway) -}}
{{- $value := get $defaults $key -}}
{{- if hasKey $tunnel $key -}}{{- $value = get $tunnel $key -}}{{- end -}}
{{- /* YAML numbers arrive as float64 and would print as 1.048576e+06. */ -}}
{{- if kindIs "float64" $value -}}{{- printf "%d" (int64 $value) -}}{{- else -}}{{- $value -}}{{- end -}}
{{- end -}}

{{/* Grace of a gateway Pod: the tunnel drain window, then the stop of its
     other listeners (the registry within agents.gateway.shutdownTimeout,
     milliseconds counted as a second), plus 5s for the process. */}}
{{- define "vorp.agentGatewayTerminationGrace" -}}
{{- $drain := int (include "vorp.durationSeconds" (toString (include "vorp.agentTunnel" (list . "drainTimeout")))) -}}
{{- $shutdown := toString (default "10s" .Values.agents.gateway.shutdownTimeout) -}}
{{- $shutdownSeconds := 1 -}}
{{- if not (hasSuffix "ms" $shutdown) -}}
{{- $shutdownSeconds = max 1 (int (include "vorp.durationSeconds" $shutdown)) -}}
{{- end -}}
{{- add $drain $shutdownSeconds 5 -}}
{{- end -}}

{{/* The former agents.gateway.anp block is refused with the mapping to its
     successor instead of being ignored: its ports and bounds would silently
     stop applying. */}}
{{- define "vorp.validateAgentTunnel" -}}
{{- /* Null or empty passes: --reuse-values keeps a key set to null. */ -}}
{{- if get .Values.agents.gateway "anp" -}}
{{- fail "agents.gateway.anp was replaced by agents.gateway.tunnel (Scout's own agent tunnel). Rename: anp.enabled -> tunnel.enabled; anp.frontendPort -> tunnel.scoutPort (default 50055); anp.verifiedAgentPort -> tunnel.agentPort (default 50057); anp.connectTimeout -> tunnel.connectTimeout; anp.maxConnections -> tunnel.maxConnections; anp.maxAgentConnections -> tunnel.maxAgentConnections; anp.shutdownTimeout -> tunnel.drainTimeout (default 60s). Removed: anp.upstreamAgentPort, anp.healthPort, anp.adminPort, anp.profilingEnabled, anp.channelSize, anp.logVerbosity. Upgrade with your values file (-f) or with --reset-then-reuse-values, not --reuse-values: the latter keeps the previous chart's agents.gateway.anp defaults. Values you set under anp yourself stay with --reset-then-reuse-values: move them to tunnel and drop the block with --set agents.gateway.anp=null" -}}
{{- end -}}
{{- $durations := dict
  "connectTimeout" (list 1 60)
  "drainTimeout" (list 1 600)
  "dialAckTimeout" (list 1 60) -}}
{{- range $key := keys $durations | sortAlpha -}}
{{- $value := toString (include "vorp.agentTunnel" (list $ $key)) -}}
{{- if not (regexMatch "^[1-9][0-9]*(s|m|h)$" $value) -}}
{{- fail (printf "agents.gateway.tunnel.%s must be a whole number of seconds, minutes or hours, like 10s" $key) -}}
{{- end -}}
{{- $seconds := int (include "vorp.durationSeconds" $value) -}}
{{- $bounds := get $durations $key -}}
{{- if or (lt $seconds (index $bounds 0)) (gt $seconds (index $bounds 1)) -}}
{{- fail (printf "agents.gateway.tunnel.%s must be between %ds and %ds" $key (index $bounds 0) (index $bounds 1)) -}}
{{- end -}}
{{- end -}}
{{- if gt (int (include "vorp.durationSeconds" (toString (include "vorp.agentTunnel" (list . "dialAckTimeout"))))) (int (include "vorp.durationSeconds" (toString (include "vorp.agentTunnel" (list . "connectTimeout"))))) -}}
{{- fail "agents.gateway.tunnel.dialAckTimeout must not exceed agents.gateway.tunnel.connectTimeout" -}}
{{- end -}}
{{- $stalled := toString (include "vorp.agentTunnel" (list . "stalledReaderTimeout")) -}}
{{- if ne $stalled "0" -}}
{{- if not (regexMatch "^[1-9][0-9]*(m|h)$" $stalled) -}}
{{- fail "agents.gateway.tunnel.stalledReaderTimeout must be \"0\" or whole minutes or hours between 1m and 24h" -}}
{{- end -}}
{{- $stalledSeconds := int (include "vorp.durationSeconds" $stalled) -}}
{{- if or (lt $stalledSeconds 60) (gt $stalledSeconds 86400) -}}
{{- fail "agents.gateway.tunnel.stalledReaderTimeout must be \"0\" or between 1m and 24h" -}}
{{- end -}}
{{- end -}}
{{- $window := int (include "vorp.agentTunnel" (list . "streamWindow")) -}}
{{- if or (lt $window 65536) (gt $window 16777216) -}}
{{- fail "agents.gateway.tunnel.streamWindow must be between 65536 and 16777216 bytes" -}}
{{- end -}}
{{- $perConnection := int (include "vorp.agentTunnel" (list . "maxStreamsPerAgentConnection")) -}}
{{- $perReplica := int (include "vorp.agentTunnel" (list . "maxStreamsPerReplica")) -}}
{{- if or (lt $perConnection 1) (gt $perConnection 65536) (lt $perReplica $perConnection) (gt $perReplica 1048576) -}}
{{- fail "agents.gateway.tunnel.maxStreamsPerAgentConnection must be between 1 and 65536 and at most maxStreamsPerReplica (at most 1048576)" -}}
{{- end -}}
{{- end -}}

{{/* Agent replicas per cluster the gateway limits are sized for:
     every replica is a separate agent instance with its own control connection
     and its own tunnel to every gateway replica. Older --reuse-values releases
     lack the key: one replica, as before. */}}
{{- define "vorp.agentReplicas" -}}
{{- int (dig "agentReplicas" 1 .Values.agents.gateway) -}}
{{- end -}}

{{/* Older --reuse-values releases lack this field; preserve their configured capacity baseline. */}}
{{- define "vorp.agentControlCapacity" -}}
{{- $minimum := add (mul (int .Values.agents.gateway.maxLiveClusters) (int (include "vorp.agentReplicas" .))) (int .Values.agents.gateway.enrollment.maxBootstrapConnections) -}}
{{- default $minimum .Values.agents.gateway.enrollment.maxControlConnections -}}
{{- end -}}

{{/* How long after expiry an agent certificate may still be renewed by its key.
     Releases upgraded with --reuse-values lack the key: Scout's own default.
     kindIs, not default: an integer 0 turns the renewal off and must stay 0. */}}
{{- define "vorp.agentExpiredRenewalGrace" -}}
{{- $grace := .Values.agents.gateway.enrollment.expiredRenewalGrace -}}
{{- if kindIs "invalid" $grace -}}2160h{{- else -}}{{- toString $grace -}}{{- end -}}
{{- end -}}

{{/* Seconds of a whole-unit duration in the schema's <n>s / <n>m / <n>h form. */}}
{{- define "vorp.durationSeconds" -}}
{{- if hasSuffix "h" . -}}
{{- mul (atoi (trimSuffix "h" .)) 3600 -}}
{{- else if hasSuffix "m" . -}}
{{- mul (atoi (trimSuffix "m" .)) 60 -}}
{{- else if hasSuffix "s" . -}}
{{- atoi (trimSuffix "s" .) -}}
{{- else -}}
{{- fail (printf "unsupported duration %q" .) -}}
{{- end -}}
{{- end -}}

{{/* Stable internal service identity for the separate tunnel-gateway Deployment. */}}
{{- define "vorp.tunnelGatewayServerName" -}}
{{- default (printf "scout-tunnel-gateway.%s.svc" .Values.namespace) .Values.agents.gateway.tls.serverName -}}
{{- end -}}

{{/*
Release-scoped RBAC name inside the shared durable registry namespace. Include
both Helm and product namespaces because same-named releases may share it.
*/}}
{{- define "vorp.tunnelGatewayRegistryRBACName" -}}
{{- $identity := printf "%s/%s/%s" .Release.Namespace .Release.Name .Values.namespace -}}
{{- printf "scout-tunnel-gateway-registry-%s" (sha256sum $identity | trunc 16) -}}
{{- end -}}

{{/* TLS identity used by the PF runtime when dialing the private authority. */}}
{{- define "vorp.portForwardAuthorityServerName" -}}
{{- default (printf "scout-pf-authority-svc.%s.svc" .Values.namespace) .Values.scout.portForward.authority.tls.serverName -}}
{{- end -}}

{{/* A container that needs no privileges and writes only to its volumes. */}}
{{- define "vorp.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* Active provider claim overrides take precedence over the shared defaults. */}}
{{- define "vorp.oidcClaim" -}}
{{- $root := index . 0 -}}
{{- $field := index . 1 -}}
{{- $idp := index $root.Values.idp $root.Values.idp.provider -}}
{{- default (index $root.Values.scout.config.oidc $field) (index $idp $field) -}}
{{- end -}}

{{/*
The verifier audience is one shared CSV. An empty value means the active OAuth
client ID. A migration list must retain that current client ID.
*/}}
{{- define "vorp.oidcAudience" -}}
{{- $idp := index .Values.idp .Values.idp.provider -}}
{{- $raw := default $idp.clientId .Values.scout.config.oidc.audience -}}
{{- if not $raw -}}
  {{- fail "effective OIDC audience must not be empty" -}}
{{- else -}}
{{- $audiences := list -}}
{{- $hasClientID := false -}}
{{- range $entry := splitList "," $raw -}}
  {{- $audience := trim $entry -}}
  {{- if not $audience -}}
    {{- fail "scout.config.oidc.audience must be a CSV of non-empty audience values" -}}
  {{- end -}}
  {{- if eq $audience $idp.clientId -}}{{- $hasClientID = true -}}{{- end -}}
  {{- $audiences = append $audiences $audience -}}
{{- end -}}
{{- if not $hasClientID -}}
  {{- fail (printf "scout.config.oidc.audience must include the active clientId %q" $idp.clientId) -}}
{{- end -}}
{{- join "," $audiences -}}
{{- end -}}
{{- end -}}

{{/* Exact ID-token exceptions; only AttachPortForward also bypasses ext_authz. */}}
{{- define "vorp.oidcTokenBypassMethods" -}}
{{- if eq (include "vorp.portForwardEnabled" .) "true" }}
- /scout.v1.SessionService/AttachPortForward
{{- end }}
- /scout.v1.MetaService/SyncDiagnostics
- /scout.v1.SystemService/GetVersion
- /grpc.reflection.v1.ServerReflection/ServerReflectionInfo
- /grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo
{{- end -}}

{{/* The parts of jwksUrl Envoy needs apart: scheme, host, port. */}}
{{- define "vorp.jwksHost" -}}
{{- $idp := index .Values.idp .Values.idp.provider -}}
{{- $url := urlParse $idp.jwksUrl -}}
{{- trimAll "[]" (regexReplaceAll ":[0-9]+$" (index $url "host") "") -}}
{{- end -}}

{{- define "vorp.jwksPort" -}}
{{- $idp := index .Values.idp .Values.idp.provider -}}
{{- $url := urlParse $idp.jwksUrl -}}
{{- $host := index $url "host" -}}
{{- $port := trimPrefix ":" (regexFind ":[0-9]+$" $host) -}}
{{- if $port -}}{{- $port -}}{{- else if eq (index $url "scheme") "https" -}}443{{- else -}}80{{- end -}}
{{- end -}}

{{/* Fail early for cross-field combinations JSON Schema cannot express. */}}
{{- define "vorp.validate" -}}
{{- /* First, before anything else can fail on it: this chart no longer
       installs Server CE. Its images and chart come from the open core. */ -}}
{{- if .Values.scout.ce -}}
  {{- fail "scout.ce=true is no longer supported: install Server CE with the open core's chart vpce (its images vorpilot-scout-ce and vorpilot-frontend-ce come with it); this chart installs VorPilot Server only" -}}
{{- end -}}
{{- /* The setting names the edition, not whether the hub has a license key: without
       one it works too, for fewer people at a time. */ -}}
{{- if ne .Values.scout.licensingRequired "true" -}}
  {{- fail "scout.licensingRequired must stay \"true\": it doesn't mean that the hub needs a license key, it works without one" -}}
{{- end -}}
{{- /* No default admin groups: group names differ from one identity provider to
       the next, and a guessed name (admins, admin) would make whoever holds it
       in the IdP a VorPilot admin. Scout does not start without them either; the
       chart says so before anything is installed. Commas alone name nobody. */ -}}
{{- if not (regexReplaceAll "[,\\s]" (toString (dig "config" "adminGroups" "" .Values.scout)) "") -}}
  {{- fail "scout.config.adminGroups is required: the identity provider's group(s) of VorPilot admins, comma-separated (e.g. \"platform-admins\"). There is no default." -}}
{{- end -}}
{{- $provider := .Values.idp.provider -}}
{{- $idp := index .Values.idp $provider -}}
{{- /* A placeholder left in place: oauth2-proxy would not start, or nobody could sign in. */ -}}
{{- if hasPrefix "REPLACE_WITH_" (toString $idp.clientId) -}}
  {{- fail (printf "idp.%s.clientId is required: the ID of the hub's client in the identity provider" $provider) -}}
{{- end -}}
{{- if and (not .Values.oauth2Proxy.existingSecret) (or (hasPrefix "REPLACE_WITH_" (toString $idp.clientSecret)) (hasPrefix "REPLACE_WITH_" (toString .Values.oauth2Proxy.config.cookieSecret))) -}}
  {{- fail (printf "oauth2Proxy.existingSecret is required: a Secret with the keys client-secret and cookie-secret. Or set both idp.%s.clientSecret and oauth2Proxy.config.cookieSecret" $provider) -}}
{{- end -}}
{{- /* kindIs "invalid" = absent or null, so `--set scout.autoscaling.enabled=null` clears reused release values. */ -}}
{{- if not (kindIs "invalid" (index .Values.scout.autoscaling "enabled")) -}}
  {{- fail "scout.autoscaling.enabled was replaced by scout.autoscaling.mode (vpa | hpa | none); remove the old key (or --set scout.autoscaling.enabled=null)" -}}
{{- end -}}
{{- if and (eq .Values.scout.autoscaling.mode "vpa") (not .Values.vpa.enabled) -}}
  {{- fail "scout.autoscaling.mode=vpa requires vpa.enabled=true" -}}
{{- end -}}
{{- /* VorPilot Server serves port forwarding only from scout-pf:
       on the main Scout vorpf's Attach meets ext_authz (no OIDC cookie) and
       lands on any replica, not the one holding the session. */ -}}
{{- if not .Values.scout.portForward.enabled -}}
  {{- fail "scout.portForward.enabled=false is not supported in VorPilot Server: port forwarding runs only in the dedicated scout-pf runtime" -}}
{{- end -}}
{{- if and .Values.agents.crd.create (not .Values.agents.enabled) -}}
  {{- fail "agents.crd.create=true requires agents.enabled=true" -}}
{{- end -}}
{{- if and .Values.agents.registry.createNamespace (not .Values.agents.enabled) -}}
  {{- fail "agents.registry.createNamespace=true requires agents.enabled=true" -}}
{{- end -}}
{{- if and (dig "ingress" "enabled" false .Values.agents.gateway) (not .Values.agents.enabled) -}}
  {{- fail "agents.gateway.ingress.enabled=true requires agents.enabled=true" -}}
{{- end -}}
{{- if and (eq (include "vorp.agentsEnabled" .) "true") (eq .Values.agents.registry.namespace .Values.namespace) -}}
  {{- fail "agents.registry.namespace must differ from namespace so registry Secrets stay isolated from product credentials" -}}
{{- end -}}
{{- include "vorp.validateRegistryOwner" . -}}
{{- if eq (include "vorp.agentsEnabled" .) "true" -}}
  {{- /* First: with the former anp block every other tunnel check is moot. */ -}}
  {{- include "vorp.validateAgentTunnel" . -}}
  {{- $agentReplicas := int (include "vorp.agentReplicas" .) -}}
  {{- /* A rolling agent update adds one surge instance per spoke. Checked
         first: the capacity checks below are meaningless for an agent count
         the registry would refuse anyway. */ -}}
  {{- if ge $agentReplicas (int .Values.agents.gateway.maxInstancesPerCluster) -}}
    {{- fail (printf "agents.gateway.agentReplicas (%d) must stay below maxInstancesPerCluster (%d) to leave room for an agent rollout's surge instance" $agentReplicas (int .Values.agents.gateway.maxInstancesPerCluster)) -}}
  {{- end -}}
  {{- $controlCapacity := int (include "vorp.agentControlCapacity" .) -}}
  {{- if gt $controlCapacity 65536 -}}
    {{- fail "agents.gateway.enrollment.maxControlConnections effective value must not exceed 65536" -}}
  {{- end -}}
  {{- $baseControlMinimum := add (mul (int .Values.agents.gateway.maxLiveClusters) $agentReplicas) (int .Values.agents.gateway.enrollment.maxBootstrapConnections) -}}
  {{- if lt $controlCapacity $baseControlMinimum -}}
    {{- fail (printf "agents.gateway.enrollment.maxControlConnections must be at least maxLiveClusters*agentReplicas+maxBootstrapConnections (%d)" $baseControlMinimum) -}}
  {{- end -}}
  {{- /* Scout's own bounds for the agent keepalive (SCOUT_AGENT_SERVER_KEEPALIVE_*):
         a value it refuses would crashloop the surge Pod of the rollout. */ -}}
  {{- $keepaliveTime := int (include "vorp.durationSeconds" (dig "agentKeepalive" "time" "30s" .Values.agents.gateway)) -}}
  {{- $keepaliveTimeout := int (include "vorp.durationSeconds" (dig "agentKeepalive" "timeout" "20s" .Values.agents.gateway)) -}}
  {{- if or (lt $keepaliveTime 10) (gt $keepaliveTime 3600) (lt $keepaliveTimeout 1) (gt $keepaliveTimeout 60) -}}
    {{- fail "agents.gateway.agentKeepalive must satisfy 10s <= time <= 1h and 1s <= timeout <= 1m" -}}
  {{- end -}}
  {{- if eq (include "vorp.agentIngressEnabled" .) "true" -}}
    {{- if not .Values.agents.gateway.tls.create -}}
      {{- fail "agents.gateway.ingress.enabled=true requires agents.gateway.tls.create=true until external agent leaf SAN management is supported" -}}
    {{- end -}}
    {{- $ingress := default dict .Values.agents.gateway.ingress -}}
    {{- $control := default "" $ingress.controlHostname -}}
    {{- $tunnel := default "" $ingress.tunnelHostname -}}
    {{- if or (eq $control "") (eq $tunnel "") -}}
      {{- fail "agents.gateway.ingress requires non-empty controlHostname and tunnelHostname" -}}
    {{- end -}}
    {{- if or (eq $control $tunnel) (eq $control .Values.gateway.hostname) (eq $tunnel .Values.gateway.hostname) -}}
      {{- fail "agent control, tunnel and browser Gateway hostnames must be distinct" -}}
    {{- end -}}
    {{- /* One control connection per agent instance plus one tunnel from
           every instance to every gateway replica — the Envoy Gateway proxy
           limit, so only where that proxy carries the agents. */ -}}
    {{- if and (eq (include "vorp.agentGatewayIngress" .) "true") (eq (include "vorp.envoyGatewayEnabled" .) "true") -}}
      {{- $limit := int (default 24576 $ingress.connectionLimit) -}}
      {{- $minimum := add $controlCapacity (mul (int .Values.agents.gateway.maxLiveClusters) $agentReplicas (int .Values.agents.gateway.replicas)) -}}
      {{- if lt $limit $minimum -}}
        {{- fail (printf "agents.gateway.ingress.connectionLimit must be at least maxControlConnections+maxLiveClusters*agentReplicas*replicas (%d)" $minimum) -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
  {{- /* Each agent instance keeps one tunnel connection to every gateway
         replica. */ -}}
  {{- $tunnelMinimum := mul (int .Values.agents.gateway.maxLiveClusters) $agentReplicas -}}
  {{- $tunnelCapacity := int (include "vorp.agentTunnelCapacity" .) -}}
  {{- if or (lt $tunnelCapacity $tunnelMinimum) (gt $tunnelCapacity 65536) -}}
    {{- fail (printf "agents.gateway.tunnel.maxAgentConnections must be between maxLiveClusters*agentReplicas (%d) and 65536" $tunnelMinimum) -}}
  {{- end -}}
  {{- $agentCaRevision := toString .Values.agents.gateway.tls.agentCaKeyRevision -}}
  {{- $agentLeafRevision := toString .Values.agents.gateway.tls.agentServerCertificateRevision -}}
  {{- $previousLeafRevision := "-" -}}
  {{- if hasKey .Values.agents.gateway.tls "agentCaPreviousLeafRevision" -}}
    {{- $previousLeafRevision = .Values.agents.gateway.tls.agentCaPreviousLeafRevision -}}
  {{- end -}}
  {{- if .Values.agents.gateway.tls.agentCaRotateKey -}}
    {{- if eq $agentCaRevision "" -}}
      {{- fail "agents.gateway.tls.agentCaKeyRevision is required while agentCaRotateKey=true" -}}
    {{- end -}}
    {{- if eq $agentCaRevision $agentLeafRevision -}}
      {{- fail "agent CA and gateway leaf revisions must differ during CA-key rotation; rotate the CA first and the leaf in a later Helm upgrade" -}}
    {{- end -}}
    {{- if or (not (kindIs "string" $previousLeafRevision)) (ne $previousLeafRevision $agentLeafRevision) -}}
      {{- fail "agentCaPreviousLeafRevision must explicitly match the unchanged agentServerCertificateRevision during CA-key rotation" -}}
    {{- end -}}
  {{- else -}}
    {{- if ne $agentCaRevision $agentLeafRevision -}}
      {{- fail "agentCaKeyRevision and agentServerCertificateRevision must match outside the CA-first rotation phase" -}}
    {{- end -}}
    {{- if ne $previousLeafRevision "-" -}}
      {{- fail "agentCaPreviousLeafRevision must return to '-' outside the CA-first rotation phase" -}}
    {{- end -}}
  {{- end -}}
  {{- if and .Release.IsUpgrade .Values.agents.gateway.tls.create -}}
    {{- $currentLeaf := lookup "cert-manager.io/v1" "Certificate" .Values.namespace "scout-agent-gateway" -}}
    {{- $currentCA := lookup "cert-manager.io/v1" "Certificate" .Values.namespace "scout-agent-ca" -}}
    {{- if and $currentLeaf (not $currentCA) -}}
      {{- fail "gateway leaf Certificate exists without the agent CA Certificate; reconcile chart-owned PKI before upgrade" -}}
    {{- end -}}
    {{- $desiredLeafName := printf "scout-agent-gateway%s" (ternary (printf "-%s" $agentLeafRevision) "" (ne $agentLeafRevision "")) -}}
    {{- if .Values.agents.gateway.tls.agentCaRotateKey -}}
      {{- if not $currentLeaf -}}
        {{- fail "CA-first rotation requires the live gateway leaf Certificate; use --dry-run=server for validation" -}}
      {{- end -}}
      {{- $oldLeafName := printf "scout-agent-gateway%s" (ternary (printf "-%s" $previousLeafRevision) "" (ne $previousLeafRevision "")) -}}
      {{- if ne $currentLeaf.spec.commonName $oldLeafName -}}
        {{- fail "CA-first rotation must preserve the live gateway leaf revision in its first Helm upgrade" -}}
      {{- end -}}
    {{- else if and $currentLeaf (ne $currentLeaf.spec.commonName $desiredLeafName) -}}
      {{- $desiredCAName := printf "scout-agent-ca%s" (ternary (printf "-%s" $agentCaRevision) "" (ne $agentCaRevision "")) -}}
      {{- if or (not $currentCA) (ne $currentCA.spec.commonName $desiredCAName) -}}
        {{- fail "gateway leaf rotation requires the new agent CA Certificate to exist in a prior Helm upgrade" -}}
      {{- end -}}
      {{- $ready := dict "current" false -}}
      {{- range (default (list) $currentCA.status.conditions) -}}
        {{- if and (eq .type "Ready") (eq .status "True") (eq (int .observedGeneration) (int $currentCA.metadata.generation)) -}}
          {{- $_ := set $ready "current" true -}}
        {{- end -}}
      {{- end -}}
      {{- if not (get $ready "current") -}}
        {{- fail "gateway leaf rotation requires the new agent CA Certificate Ready at its current generation" -}}
      {{- end -}}
    {{- else if and (not $currentLeaf) $currentCA -}}
      {{- fail "agent CA Certificate exists without the gateway leaf Certificate; reconcile chart-owned PKI before upgrade" -}}
    {{- end -}}
  {{- end -}}
  {{- $ports := dict -}}
  {{- $endpoints := list
    (dict "name" "agents.gateway.port" "value" $.Values.agents.gateway.port)
    (dict "name" "agents.gateway.bootstrapPort" "value" $.Values.agents.gateway.bootstrapPort)
    (dict "name" "agents.gateway.tunnel.agentPort" "value" (include "vorp.agentTunnel" (list $ "agentPort")))
    (dict "name" "agents.gateway.tunnel.scoutPort" "value" (include "vorp.agentTunnel" (list $ "scoutPort")))
    (dict "name" "agents.gateway.healthPort" "value" (include "vorp.agentGatewayHealthPort" $)) -}}
  {{- if .Values.scout.metrics.enabled -}}
    {{- $endpoints = append $endpoints (dict "name" "scout.metrics.port" "value" .Values.scout.metrics.port) -}}
  {{- end -}}
  {{- range $endpoint := $endpoints -}}
    {{- $port := printf "%d" (int (index $endpoint "value")) -}}
    {{- if hasKey $ports $port -}}
      {{- fail (printf "%s and %s must use distinct ports" (index $ports $port) (index $endpoint "name")) -}}
    {{- end -}}
    {{- $_ := set $ports $port (index $endpoint "name") -}}
  {{- end -}}
  {{- if lt (int .Values.agents.gateway.enrollment.maxCertificatesPerCluster) (mul 2 (int .Values.agents.gateway.maxInstancesPerCluster)) -}}
    {{- fail "agents.gateway.enrollment.maxCertificatesPerCluster must be at least twice agents.gateway.maxInstancesPerCluster" -}}
  {{- end -}}
  {{- $watchRaw := toString .Values.agents.gateway.watchRetryDelay -}}
  {{- $watchAmount := int64 (regexFind "^[1-9][0-9]*" $watchRaw) -}}
  {{- $watchUnit := regexFind "(ms|s|m|h)$" $watchRaw -}}
  {{- $watchMillis := $watchAmount -}}
  {{- if eq $watchUnit "s" -}}{{- $watchMillis = mul $watchAmount 1000 -}}{{- end -}}
  {{- if eq $watchUnit "m" -}}{{- $watchMillis = mul (mul $watchAmount 60) 1000 -}}{{- end -}}
  {{- if eq $watchUnit "h" -}}{{- $watchMillis = mul (mul (mul $watchAmount 60) 60) 1000 -}}{{- end -}}
  {{- if or (lt $watchMillis 100) (gt $watchMillis 60000) -}}
    {{- fail "agents.gateway.watchRetryDelay must be between 100ms and 1m" -}}
  {{- end -}}
  {{- $accessWatchRaw := toString .Values.agents.gateway.enrollment.accessWatchRetryDelay -}}
  {{- $accessWatchAmount := int64 (regexFind "^[1-9][0-9]*" $accessWatchRaw) -}}
  {{- $accessWatchUnit := regexFind "(ms|s|m|h)$" $accessWatchRaw -}}
  {{- $accessWatchMillis := $accessWatchAmount -}}
  {{- if eq $accessWatchUnit "s" -}}{{- $accessWatchMillis = mul $accessWatchAmount 1000 -}}{{- end -}}
  {{- if eq $accessWatchUnit "m" -}}{{- $accessWatchMillis = mul (mul $accessWatchAmount 60) 1000 -}}{{- end -}}
  {{- if eq $accessWatchUnit "h" -}}{{- $accessWatchMillis = mul (mul (mul $accessWatchAmount 60) 60) 1000 -}}{{- end -}}
  {{- if or (lt $accessWatchMillis 100) (gt $accessWatchMillis 60000) -}}
    {{- fail "agents.gateway.enrollment.accessWatchRetryDelay must be between 100ms and 1m" -}}
  {{- end -}}
  {{- range $bound := list
    (dict "name" "agents.gateway.enrollment.credentialReconcileRetryDelay" "value" (default "2s" .Values.agents.gateway.enrollment.credentialReconcileRetryDelay) "minimumMillis" 100)
    (dict "name" "agents.gateway.enrollment.credentialInformerRefreshTimeout" "value" (default "15s" .Values.agents.gateway.enrollment.credentialInformerRefreshTimeout) "minimumMillis" 1)
    (dict "name" "agents.gateway.enrollment.credentialSessionCloseTimeout" "value" (default "5s" .Values.agents.gateway.enrollment.credentialSessionCloseTimeout) "minimumMillis" 1) -}}
    {{- $raw := toString (index $bound "value") -}}
    {{- $amount := int64 (regexFind "^[1-9][0-9]*" $raw) -}}
    {{- $unit := regexFind "(ms|s|m|h)$" $raw -}}
    {{- $millis := $amount -}}
    {{- if eq $unit "s" -}}{{- $millis = mul $amount 1000 -}}{{- end -}}
    {{- if eq $unit "m" -}}{{- $millis = mul (mul $amount 60) 1000 -}}{{- end -}}
    {{- if eq $unit "h" -}}{{- $millis = mul (mul (mul $amount 60) 60) 1000 -}}{{- end -}}
    {{- if or (lt $millis (int64 (index $bound "minimumMillis"))) (gt $millis 60000) -}}
      {{- fail (printf "%s must be between %dms and 1m" (index $bound "name") (index $bound "minimumMillis")) -}}
    {{- end -}}
  {{- end -}}
  {{- range $bound := list
    (dict "name" "agents.gateway.enrollment.tokenDefaultTtl" "value" .Values.agents.gateway.enrollment.tokenDefaultTtl "hours" 720)
    (dict "name" "agents.gateway.enrollment.tokenMaxTtl" "value" .Values.agents.gateway.enrollment.tokenMaxTtl "hours" 720)
    (dict "name" "agents.gateway.enrollment.certificateTtl" "value" .Values.agents.gateway.enrollment.certificateTtl "hours" 720)
    (dict "name" "agents.gateway.enrollment.certificateMaxTtl" "value" .Values.agents.gateway.enrollment.certificateMaxTtl "hours" 720)
    (dict "name" "agents.gateway.enrollment.accessCredentialMaxTtl" "value" .Values.agents.gateway.enrollment.accessCredentialMaxTtl "hours" 24) -}}
    {{- $raw := toString (index $bound "value") -}}
    {{- $amount := int64 (regexFind "^[1-9][0-9]*" $raw) -}}
    {{- $unit := regexFind "(ms|s|m|h)$" $raw -}}
    {{- $hours := int64 (index $bound "hours") -}}
    {{- $limit := $hours -}}
    {{- if eq $unit "m" -}}{{- $limit = mul $hours 60 -}}{{- end -}}
    {{- if eq $unit "s" -}}{{- $limit = mul (mul $hours 60) 60 -}}{{- end -}}
    {{- if eq $unit "ms" -}}{{- $limit = mul (mul (mul $hours 60) 60) 1000 -}}{{- end -}}
    {{- if gt $amount $limit -}}
      {{- fail (printf "%s exceeds the immutable %dh safety limit" (index $bound "name") $hours) -}}
    {{- end -}}
  {{- end -}}
  {{- $grace := include "vorp.agentExpiredRenewalGrace" . -}}
  {{- if not (has $grace (list "0" "0s")) -}}
    {{- $graceSeconds := int64 (include "vorp.durationSeconds" $grace) -}}
    {{- if or (lt $graceSeconds 60) (gt $graceSeconds 31536000) -}}
      {{- fail "agents.gateway.enrollment.expiredRenewalGrace must be 0 or between 1m and 8760h" -}}
    {{- end -}}
  {{- end -}}
  {{- $reconcileRaw := toString .Values.agents.gateway.enrollment.recoveryReconcileTimeout -}}
  {{- $reconcileAmount := int64 (regexFind "^[1-9][0-9]*" $reconcileRaw) -}}
  {{- $reconcileUnit := regexFind "(ms|s|m)$" $reconcileRaw -}}
  {{- if or (and (eq $reconcileUnit "m") (gt $reconcileAmount 1)) (and (eq $reconcileUnit "s") (gt $reconcileAmount 60)) (and (eq $reconcileUnit "ms") (gt $reconcileAmount 60000)) -}}
    {{- fail "agents.gateway.enrollment.recoveryReconcileTimeout must not exceed 1m" -}}
  {{- end -}}
{{- end -}}
{{- if not $idp -}}{{- fail (printf "idp.provider %q has no configuration" $provider) -}}{{- end -}}
{{- /* Every hub has the OIDC perimeter: without it Scout
       gets no trusted id_token. */ -}}
{{- if not .Values.oidc.enabled -}}
  {{- fail "oidc.enabled=false is not supported: every VorPilot Server deployment runs behind the OIDC perimeter (oauth2-proxy)" -}}
{{- end -}}
{{- range $field := list "issuerUrl" "loginUrl" "redeemUrl" "jwksUrl" "clientId" -}}
  {{- if not (index $idp $field) -}}{{- fail (printf "idp.%s.%s is required" $provider $field) -}}{{- end -}}
{{- end -}}
{{- /* The secrets come from the operator's Secret or from values. The chart's
       own Secret cannot be taken over by name: with existingSecret set the chart
       stops rendering it, and helm upgrade deletes it. */ -}}
{{- if eq (toString .Values.oauth2Proxy.existingSecret) "oauth2-proxy-credentials" -}}
  {{- fail "oauth2Proxy.existingSecret must not be oauth2-proxy-credentials: the chart owns that Secret and helm upgrade would delete it — copy it under another name" -}}
{{- end -}}
{{- if not .Values.oauth2Proxy.existingSecret -}}
  {{- if not $idp.clientSecret -}}
    {{- fail (printf "idp.%s.clientSecret is required without oauth2Proxy.existingSecret" $provider) -}}
  {{- end -}}
  {{- if not .Values.oauth2Proxy.config.cookieSecret -}}
    {{- fail "oauth2Proxy.config.cookieSecret is required without oauth2Proxy.existingSecret" -}}
  {{- end -}}
{{- end -}}
{{- $chartFlags := include "vorp.oauth2ProxyChartFlags" . | fromJsonArray -}}
{{- range $argument := (default (list) .Values.oauth2Proxy.extraArgs) -}}
  {{- $flag := regexReplaceAll "=.*$" (toString $argument) "" -}}
  {{- if has $flag $chartFlags -}}
    {{- fail (printf "oauth2Proxy.extraArgs must not repeat %s: the chart sets it" $flag) -}}
  {{- end -}}
{{- end -}}
{{- range $field := list "issuerUrl" "loginUrl" "redeemUrl" "jwksUrl" -}}
  {{- $value := index $idp $field -}}
  {{- if not (regexMatch "^https?://([A-Za-z0-9._-]+|\\[[0-9A-Fa-f:]+\\])(:[0-9]+)?(/[^?#]*)?$" $value) -}}
    {{- fail (printf "idp.%s.%s must be an absolute http(s) URL without query or fragment" $provider $field) -}}
  {{- end -}}
  {{- $authorityPort := trimPrefix ":" (regexFind ":[0-9]+(/|$)" $value | trimSuffix "/") -}}
  {{- if and $authorityPort (or (lt (atoi $authorityPort) 1) (gt (atoi $authorityPort) 65535)) -}}
    {{- fail (printf "idp.%s.%s contains an invalid TCP port" $provider $field) -}}
  {{- end -}}
{{- end -}}
{{- with $idp.introspectUrl -}}
  {{- if not (regexMatch "^https?://([A-Za-z0-9._-]+|\\[[0-9A-Fa-f:]+\\])(:[0-9]+)?(/[^?#]*)?$" .) -}}
    {{- fail (printf "idp.%s.introspectUrl must be empty or an absolute http(s) URL without query or fragment" $provider) -}}
  {{- end -}}
{{- end -}}
{{- $_ := include "vorp.oidcAudience" . -}}
{{- if not (include "vorp.oidcClaim" (list . "emailClaim")) -}}{{- fail "effective OIDC email claim must not be empty" -}}{{- end -}}
{{- if not (include "vorp.oidcClaim" (list . "groupsClaim")) -}}{{- fail "effective OIDC groups claim must not be empty" -}}{{- end -}}
{{- with .Values.oidc.caBundle -}}
  {{- if not (and (contains "-----BEGIN CERTIFICATE-----" .) (contains "-----END CERTIFICATE-----" .)) -}}
    {{- fail "oidc.caBundle must contain PEM certificate data" -}}
  {{- end -}}
{{- end -}}
{{- $scoutHealth := int (include "vorp.scoutHealthPort" .) -}}
{{- $scoutPorts := dict "scout.port" .Values.scout.port -}}
{{- if .Values.scout.metrics.enabled }}{{ $_ := set $scoutPorts "scout.metrics.port" .Values.scout.metrics.port }}{{ end -}}
{{- /* The debug server's port, Scout's default 9090, when it runs: Scout refuses
       a health port equal to it at start (as vorp.metricsPortCheck does). */ -}}
{{- if eq (toString .Values.scout.config.debugEnabled) "true" }}{{ $_ := set $scoutPorts "the debug server (9090, scout.config.debugEnabled)" 9090 }}{{ end -}}
{{- if eq (include "vorp.portForwardEnabled" .) "true" }}{{ $_ := set $scoutPorts "scout.portForward.authority.port" .Values.scout.portForward.authority.port }}{{ end -}}
{{- range $name, $other := $scoutPorts -}}
  {{- if eq $scoutHealth (int $other) -}}
    {{- fail (printf "scout.healthPort %d is taken by %s" $scoutHealth $name) -}}
  {{- end -}}
{{- end -}}
{{- if eq (include "vorp.portForwardEnabled" .) "true" -}}
  {{- $authority := .Values.scout.portForward.authority -}}
  {{- $_ := include "vorp.portForwardLimits" . -}}
  {{- if eq (int $authority.port) (int .Values.scout.port) -}}
    {{- fail "scout.portForward.authority.port must differ from scout.port" -}}
  {{- end -}}
  {{- if eq (int .Values.scout.portForward.debugPort) (int .Values.scout.port) -}}
    {{- fail "scout.portForward.debugPort must differ from scout.port" -}}
  {{- end -}}
  {{- $health := int (include "vorp.portForwardHealthPort" .) -}}
  {{- range $name, $other := dict "scout.port" .Values.scout.port "scout.portForward.authority.port" $authority.port "scout.portForward.debugPort" .Values.scout.portForward.debugPort -}}
    {{- if eq $health (int $other) -}}
      {{- fail (printf "scout.portForward.healthPort %d is taken by %s" $health $name) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
