{{/*
_helpers.tpl: names, labels, defaults for values that releases upgraded with
--reuse-values may lack, and render-time validation that mirrors the
remote-agent runtime so bad values fail the upgrade, not the new pods.
*/}}
{{/* Fixed, not the chart's name: every resource name, the selector and the
     cluster-scoped RBAC names derive from it, and installed agents keep them
     across upgrades whatever the chart is called. */}}
{{- define "vorp-agent.name" -}}
vorp-agent
{{- end -}}

{{- define "vorp-agent.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "vorp-agent.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Cluster-scoped RBAC must not collide across namespaces. */}}
{{- define "vorp-agent.clusterName" -}}
{{- $scope := printf "%s/%s" .Release.Namespace .Release.Name -}}
{{- printf "%s-%s" (include "vorp-agent.fullname" .) (sha256sum $scope | trunc 8) -}}
{{- end -}}

{{/*
The PriorityClass the chart creates (priorityClass.create): cluster-scoped,
so named after this release's namespace and name unless priorityClass.name says
otherwise. Empty when it creates none (also for releases upgraded with
--reuse-values from a chart without the key).
*/}}
{{- define "vorp-agent.priorityClassCreated" -}}
{{- $class := .Values.priorityClass | default dict -}}
{{- if $class.create }}{{ $class.name | default (printf "%s-critical" (include "vorp-agent.clusterName" .)) }}{{ end -}}
{{- end -}}

{{/* The agent pod's priorityClassName: the user's class, else the chart's. */}}
{{- define "vorp-agent.priorityClassName" -}}
{{- .Values.priorityClassName | default (include "vorp-agent.priorityClassCreated" .) -}}
{{- end -}}

{{- define "vorp-agent.labels" -}}
app.kubernetes.io/name: {{ include "vorp-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: vorp
{{- end -}}

{{- define "vorp-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vorp-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Releases upgraded with --reuse-values carry no replicas key. */}}
{{- define "vorp-agent.replicas" -}}
{{- int (default 1 .Values.replicas) -}}
{{- end -}}

{{- define "vorp-agent.writerLeaseName" -}}
{{- default (printf "%s-writer" (include "vorp-agent.fullname" .)) (dig "writerLease" "name" "" .Values.agent) -}}
{{- end -}}

{{/* Milliseconds of a duration in the schema's <n>ms / <n>s / <n>m form. */}}
{{- define "vorp-agent.durationMs" -}}
{{- if hasSuffix "ms" . -}}
{{- atoi (trimSuffix "ms" .) -}}
{{- else if hasSuffix "s" . -}}
{{- mul (atoi (trimSuffix "s" .)) 1000 -}}
{{- else if hasSuffix "m" . -}}
{{- mul (atoi (trimSuffix "m" .)) 60000 -}}
{{- else -}}
{{- fail (printf "unsupported duration %q" .) -}}
{{- end -}}
{{- end -}}

{{/* Mirror the runtime's writer checks (client-go leader election ordering,
Scout's 5m Lease cap, the 1h caps on step-down and renewal spread) so a bad
value fails the render instead of crash-looping new pods behind
maxUnavailable 0. Whole seconds for the duration are enforced by the schema.
A step-down bound below agent.retryMaxDelay is raised by the runtime, not
rejected, so it is not compared here. */}}
{{- define "vorp-agent.validateWriterLease" -}}
{{- $duration := atoi (include "vorp-agent.durationMs" (dig "writerLease" "duration" "15s" .Values.agent)) -}}
{{- $renew := atoi (include "vorp-agent.durationMs" (dig "writerLease" "renewDeadline" "10s" .Values.agent)) -}}
{{- $retry := atoi (include "vorp-agent.durationMs" (dig "writerLease" "retryPeriod" "2s" .Values.agent)) -}}
{{- if or (lt $retry 100) (le (mul $renew 5) (mul $retry 6)) (le $duration $renew) (gt $duration 300000) -}}
{{- fail "agent.writerLease must satisfy 100ms <= retryPeriod, 1.2 x retryPeriod < renewDeadline < duration <= 5m" -}}
{{- end -}}
{{- if gt (atoi (include "vorp-agent.durationMs" (dig "writerLease" "stepDownAfter" "2m" .Values.agent))) 3600000 -}}
{{- fail "agent.writerLease.stepDownAfter must be at most 60m" -}}
{{- end -}}
{{- if gt (atoi (include "vorp-agent.durationMs" (dig "renewalSwitchSpread" "5m" .Values.agent))) 3600000 -}}
{{- fail "agent.renewalSwitchSpread must be at most 60m" -}}
{{- end -}}
{{- end -}}

{{/* repository:tag, plus @digest when the operator sets one. An empty tag
     means the chart's appVersion: chart version X runs the image tagged X. */}}
{{- define "vorp-agent.image" -}}
{{- $reference := printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag | toString) -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" $reference .Values.image.digest -}}
{{- else -}}
{{- $reference -}}
{{- end -}}
{{- end -}}

{{- define "vorp-agent.enrollmentSecret" -}}
{{- default (printf "%s-enrollment" (include "vorp-agent.fullname" .)) .Values.enrollment.existingSecretName -}}
{{- end -}}

{{/* Seconds of a whole-unit Go duration such as 1h30m or 45s. */}}
{{- define "vorp-agent.durationSeconds" -}}
{{- $value := .value -}}
{{- if not (regexMatch "^([0-9]{1,8}h)?([0-9]{1,8}m)?([0-9]{1,8}s)?$" $value) -}}
{{- fail (printf "%s must be a whole-unit Go duration" .name) -}}
{{- end -}}
{{- $hours := atoi (default "0" (trimSuffix "h" (regexFind "[0-9]+h" $value))) -}}
{{- $minutes := atoi (default "0" (trimSuffix "m" (regexFind "[0-9]+m" $value))) -}}
{{- $seconds := atoi (default "0" (trimSuffix "s" (regexFind "[0-9]+s" $value))) -}}
{{- add (mul $hours 3600) (mul $minutes 60) $seconds -}}
{{- end -}}

{{/* Keep chart values in the gateway's gRPC keepalive-enforcement window:
     min and max in seconds — the control connection 5m to 24h, the tunnel
     connections 20s to 1h. */}}
{{- define "vorp-agent.validateKeepalive" -}}
{{- $total := int (include "vorp-agent.durationSeconds" .) -}}
{{- if or (lt $total (int .min)) (gt $total (int .max)) -}}
{{- fail (printf "%s must be between %s and %s" .name .minText .maxText) -}}
{{- end -}}
{{- end -}}

{{/* Termination grace of the agent Pod: the tunnel's shutdown window plus 15s
     for the kubelet and the process to stop. Releases upgraded with
     --reuse-values may lack the key: Scout's default. */}}
{{- define "vorp-agent.terminationGrace" -}}
{{- $window := dig "tunnel" "shutdownTimeout" "30s" .Values.agent -}}
{{- $seconds := int (include "vorp-agent.durationSeconds" (dict "name" "agent.tunnel.shutdownTimeout" "value" $window)) -}}
{{- if or (lt $seconds 1) (gt $seconds 600) -}}
{{- fail "agent.tunnel.shutdownTimeout must be between 1s and 10m" -}}
{{- end -}}
{{- add $seconds 15 -}}
{{- end -}}

{{/* Gateway endpoints: host + port, the host doubling as the TLS server
     name. The address/serverName keys of older releases are refused with a
     migration hint rather than silently ignored. */}}
{{- define "vorp-agent.validateGateway" -}}
{{- $legacy := list -}}
{{- range $key := list "address" "serverName" "tunnelAddress" "tunnelServerName" -}}
{{- if index $.Values.gateway $key -}}{{- $legacy = append $legacy (printf "gateway.%s" $key) -}}{{- end -}}
{{- end -}}
{{- if $legacy -}}
{{- /* Emptied, not nulled: with --reuse-values Helm keeps a key set to null. */ -}}
{{- fail (printf "%s replaced by gateway.host/port and gateway.tunnelHost/tunnelPort: upgrade with --set-string %s plus --set-string gateway.host=<control host> --set-string gateway.tunnelHost=<tunnel host> (and --set gateway.port=<n> / gateway.tunnelPort=<n> if not 443; a release without replicas support needs --reset-then-reuse-values and the hub's image)" (join ", " $legacy) "gateway.address=,gateway.serverName=,gateway.tunnelAddress=,gateway.tunnelServerName=") -}}
{{- end -}}
{{- /* Exactly one CA source: a transition bundle put into the key the release
       does not use would otherwise be ignored without a word. */ -}}
{{- if and (include "vorp-agent.caBundlePem" .) (trim (dig "caBundleBase64" "" .Values.gateway | default "")) -}}
{{- fail "gateway.caBundle and gateway.caBundleBase64 are both set: keep the agent CA in one of them (installs from VorPilot use caBundleBase64; to rotate, put the base64 of the transition bundle there, or move to caBundle with --set-string gateway.caBundleBase64=)" -}}
{{- end -}}
{{- if or (not (dig "host" "" .Values.gateway)) (not (dig "tunnelHost" "" .Values.gateway)) -}}
{{- fail "gateway.host and gateway.tunnelHost are required: the hub's agent control and tunnel hosts" -}}
{{- end -}}
{{- /* b64dec returns an error text instead of failing, so check the result. */ -}}
{{- if not (contains "-----BEGIN CERTIFICATE-----" (include "vorp-agent.gatewayCABundle" .)) -}}
{{- fail "gateway.caBundleBase64 (base64 of the PEM) or gateway.caBundle must hold the agent CA certificate" -}}
{{- end -}}
{{- end -}}

{{/* rbacBootstrap: the subchart may render only the group bindings. A
     release upgraded with --reuse-values from a chart without the subchart gets
     none of this chart's rbacBootstrap defaults, so `--set
     rbacBootstrap.enabled=true` alone would fall back to the subchart's own
     defaults — a second impersonator SA with a long-lived token on top of the
     group bindings. Refuse that instead of rendering it. */}}
{{- define "vorp-agent.validateRbacBootstrap" -}}
{{- $rbac := .Values.rbacBootstrap | default dict -}}
{{- if $rbac.enabled -}}
{{- $sa := $rbac.serviceAccount | default dict -}}
{{- $groups := $rbac.impersonatedGroups | default dict -}}
{{- if or (not (hasKey $sa "create")) $sa.create (not $groups.enabled) -}}
{{- fail "rbacBootstrap.enabled needs rbacBootstrap.serviceAccount.create=false and rbacBootstrap.impersonatedGroups.enabled=true (this chart's defaults): the agent impersonates with its own ServiceAccount. On a release upgraded with --reuse-values from an older chart use --reset-then-reuse-values (Helm >= 3.14) so these defaults and the group lists apply, or set them explicitly" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Ports and caBundleBase64 are read with dig: helm upgrade --reuse-values
     (recovery, migration) does not merge new chart defaults into an older
     release's values. */}}
{{- define "vorp-agent.gatewayAddress" -}}
{{- printf "%s:%d" .Values.gateway.host (int (dig "port" 443 .Values.gateway)) -}}
{{- end -}}

{{- define "vorp-agent.tunnelAddress" -}}
{{- printf "%s:%d" .Values.gateway.tunnelHost (int (dig "tunnelPort" 443 .Values.gateway)) -}}
{{- end -}}

{{/* The caBundle value. The old placeholder counts as unset: it is the chart
     default an older release still carries under --reuse-values, not a CA. */}}
{{- define "vorp-agent.caBundlePem" -}}
{{- $pem := dig "caBundle" "" .Values.gateway | default "" | trim -}}
{{- if not (contains "REPLACE_WITH_GATEWAY_CA" $pem) -}}{{- $pem -}}{{- end -}}
{{- end -}}

{{/* The agent CA PEM: caBundleBase64 when set (the one-command install), else caBundle. */}}
{{- define "vorp-agent.gatewayCABundle" -}}
{{- $encoded := trim (dig "caBundleBase64" "" .Values.gateway | default "") -}}
{{- if $encoded -}}
{{- b64dec $encoded | trim -}}
{{- else -}}
{{- include "vorp-agent.caBundlePem" . -}}
{{- end -}}
{{- end -}}

{{/* "true" when the agent serves metrics, "" otherwise (an include is a
     string: "false" would test true). dig: older values have no metrics. */}}
{{- define "vorp-agent.metricsEnabled" -}}
{{- if dig "enabled" false (.Values.metrics | default dict) -}}true{{- end -}}
{{- end -}}

{{/* The metrics port; the readiness port cannot be it (the agent would fail
     to listen twice and crash-loop). */}}
{{- define "vorp-agent.metricsPort" -}}
{{- $port := int (dig "port" 9091 (.Values.metrics | default dict)) -}}
{{- if eq $port (int .Values.agent.tunnel.healthPort) -}}
{{- fail (printf "metrics.port %d is taken by agent.tunnel.healthPort" $port) -}}
{{- end -}}
{{- $port -}}
{{- end -}}
