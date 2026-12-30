{{- /*
  Metrics port of Scout, scout-pf and the agent tunnel gateway:
  /metrics only, on scout.metrics.port, rendered only with scout.metrics.enabled.
*/ -}}

{{- /* Fails the render when the metrics port is another listener of a Scout pod:
       Scout rejects the collision at start and the pod would crash-loop. 9090 is
       Scout's own debug port, which the hub Scout uses when debugEnabled. */ -}}
{{- define "vorp.metricsPortCheck" -}}
{{- if .Values.scout.metrics.enabled }}
{{- $port := int .Values.scout.metrics.port }}
{{- $taken := dict
  "scout.port" .Values.scout.port
  "scout.portForward.debugPort" .Values.scout.portForward.debugPort
  "scout.portForward.healthPort" (include "vorp.portForwardHealthPort" .)
  "scout.portForward.authority.port" .Values.scout.portForward.authority.port
  "agents.gateway.port" .Values.agents.gateway.port
  "agents.gateway.bootstrapPort" .Values.agents.gateway.bootstrapPort
  "agents.gateway.tunnel.scoutPort" (include "vorp.agentTunnel" (list . "scoutPort"))
  "agents.gateway.tunnel.agentPort" (include "vorp.agentTunnel" (list . "agentPort")) }}
{{- if eq (toString .Values.scout.config.debugEnabled) "true" }}
{{- $_ := set $taken "Scout debug port" 9090 }}
{{- end }}
{{- /* Envoy, oauth2-proxy and scout-kube-proxy serve their metrics on the
       same port: none of their own listeners may hold it. */}}
{{- $_ := set $taken "envoy.port" .Values.envoy.port }}
{{- $_ := set $taken "Envoy admin port" (include "vorp.envoyAdminPort" .) }}
{{- $_ := set $taken "oauth2Proxy.port" .Values.oauth2Proxy.port }}
{{- if eq (include "vorp.kubeAccessEnabled" .) "true" }}
{{- $_ := set $taken "scout.kubeAccess.port" (include "vorp.kubeAccess" (list . "port" 8080)) }}
{{- $_ := set $taken "scout.kubeAccess.envoyPort" (include "vorp.kubeAccess" (list . "envoyPort" 8081)) }}
{{- end }}
{{- range $name, $other := $taken }}
{{- if eq $port (int $other) }}
{{- fail (printf "scout.metrics.port %d is taken by %s" $port $name) }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- /* containerPort entry for a pod's ports list. */ -}}
{{- define "vorp.metricsContainerPort" -}}
{{- if .Values.scout.metrics.enabled }}
- name: metrics
  containerPort: {{ .Values.scout.metrics.port }}
  protocol: TCP
{{- end }}
{{- end -}}

{{- /* prometheus.io annotations for a pod template, with scout.metrics.podAnnotations. */ -}}
{{- define "vorp.metricsPodAnnotations" -}}
{{- if and .Values.scout.metrics.enabled .Values.scout.metrics.podAnnotations }}
prometheus.io/scrape: "true"
prometheus.io/port: {{ .Values.scout.metrics.port | quote }}
prometheus.io/path: /metrics
{{- end }}
{{- end -}}

{{- /* Env entries for a container that does not read scout-config (the tunnel gateway). */ -}}
{{- define "vorp.metricsEnv" -}}
{{- if .Values.scout.metrics.enabled }}
- name: SCOUT_METRICS_PORT
  value: {{ .Values.scout.metrics.port | quote }}
{{- end }}
{{- if .Values.scout.metrics.perfDetail }}
- name: SCOUT_PERF_DETAIL
  value: {{ .Values.scout.metrics.perfDetail | quote }}
{{- end }}
{{- end -}}

{{- /* SCOUT_CLUSTER_SIZE_INTERVAL for scout-config; dig: values from an older
       chart (--reuse-values) have no key. */ -}}
{{- define "vorp.clusterSizeIntervalEnv" -}}
{{- with dig "clusterSizeInterval" "" .Values.scout.metrics }}
SCOUT_CLUSTER_SIZE_INTERVAL: {{ . | quote }}
{{- end }}
{{- end -}}

{{- /* Envoy's admin interface listens on loopback only, on this port; the
       metrics listener exposes one read of it. */ -}}
{{- define "vorp.envoyAdminPort" -}}9901{{- end -}}

{{- /* Envoy's admin block (top level of envoy.yaml), with metrics only. */ -}}
{{- define "vorp.envoyAdmin" -}}
{{- if .Values.scout.metrics.enabled }}
# Envoy's admin interface: loopback only, never reachable from outside the
# pod. The metrics listener exposes one read of it, GET /stats/prometheus.
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: {{ include "vorp.envoyAdminPort" . }}
{{- end }}
{{- end -}}

{{- /* Envoy's metrics listener: GET /metrics on scout.metrics.port is the
       admin's /stats/prometheus; every other path and method is a 404, so no
       admin endpoint that changes anything (or dumps the config) is reachable. */ -}}
{{- define "vorp.envoyMetricsListener" -}}
{{- if .Values.scout.metrics.enabled }}
- name: metrics_listener
  address:
    socket_address:
      address: 0.0.0.0
      port_value: {{ .Values.scout.metrics.port }}
  filter_chains:
  - filters:
    - name: envoy.filters.network.http_connection_manager
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
        codec_type: AUTO
        stat_prefix: metrics_http
        route_config:
          name: metrics_route
          virtual_hosts:
          - name: metrics
            domains: ["*"]
            routes:
            - match:
                path: /metrics
                headers:
                - name: ":method"
                  string_match:
                    exact: GET
              route:
                cluster: envoy_admin
                prefix_rewrite: /stats/prometheus
            - match:
                prefix: "/"
              direct_response:
                status: 404
        http_filters:
        - name: envoy.filters.http.router
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
{{- end }}
{{- end -}}

{{- /* The upstream of the metrics listener: Envoy's own admin on loopback. */ -}}
{{- define "vorp.envoyAdminCluster" -}}
{{- if .Values.scout.metrics.enabled }}
- name: envoy_admin
  type: STATIC
  connect_timeout: 1s
  load_assignment:
    cluster_name: envoy_admin
    endpoints:
    - lb_endpoints:
      - endpoint:
          address:
            socket_address:
              address: 127.0.0.1
              port_value: {{ include "vorp.envoyAdminPort" . }}
{{- end }}
{{- end -}}

{{- /* Envoy's access log: one JSON line per request. path drops the query
       string (an OAuth callback carries its code there); the kube listener
       logs no path at all (it names namespaces and objects). */ -}}
{{- define "vorp.envoyAccessLog" -}}
{{- $root := index . 0 }}
{{- $listener := index . 1 }}
{{- /* envoy.accessLog; unset counts as on (values from an older chart, --reuse-values). */}}
{{- if ne $root.Values.envoy.accessLog false }}
access_log:
- name: envoy.access_loggers.stdout
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog
    log_format:
      json_format:
        time: "%START_TIME%"
        component: envoy
        listener: {{ $listener }}
        method: "%REQ(:METHOD)%"
        {{- if eq $listener "ui" }}
        path: "%REQ_WITHOUT_QUERY(:PATH)%"
        {{- end }}
        protocol: "%PROTOCOL%"
        status: "%RESPONSE_CODE%"
        {{- /* No gRPC status: the gRPC-Web filter moves the trailers into the
               body before the log sees them, so it would read Unknown for every
               call. Scout's own access log has the code. */}}
        flags: "%RESPONSE_FLAGS%"
        duration_ms: "%DURATION%"
        bytes_in: "%BYTES_RECEIVED%"
        bytes_out: "%BYTES_SENT%"
        upstream: "%UPSTREAM_HOST%"
      {{- if eq $listener "ui" }}
      formatters:
      - name: envoy.formatter.req_without_query
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery
      {{- end }}
{{- end }}
{{- end -}}

{{- /* Access log key: the Secret's name (the operator's or the chart's). */ -}}
{{- define "vorp.accessLogSecretName" -}}
{{- dig "accessLog" "existingSecret" "" .Values.scout | default "scout-access-log-key" -}}
{{- end -}}

{{- /* "true" when Scout writes the access log (dig: older values have no key). */ -}}
{{- define "vorp.accessLogEnabled" -}}
{{- ne (dig "accessLog" "enabled" true .Values.scout) false -}}
{{- end -}}

{{- /* "true" when the hub hashes users in the access log: whenever the log is
       on (this chart runs the hub's extension; Server CE is the core's chart). */ -}}
{{- define "vorp.accessLogKeyed" -}}
{{- include "vorp.accessLogEnabled" . -}}
{{- end -}}

{{- /* Env, mount and volume of the access log key for the hub Scout and scout-pf. */ -}}
{{- define "vorp.accessLogKeyEnv" -}}
{{- if eq (include "vorp.accessLogKeyed" .) "true" }}
- name: SCOUT_ACCESS_LOG_HASH_KEY_FILE
  value: /etc/scout/access-log/key
{{- end }}
{{- end -}}

{{- define "vorp.accessLogKeyMount" -}}
{{- if eq (include "vorp.accessLogKeyed" .) "true" }}
- name: access-log-key
  mountPath: /etc/scout/access-log
  readOnly: true
{{- end }}
{{- end -}}

{{- define "vorp.accessLogKeyVolume" -}}
{{- if eq (include "vorp.accessLogKeyed" .) "true" }}
- name: access-log-key
  secret:
    secretName: {{ include "vorp.accessLogSecretName" . }}
    items:
    - key: key
      path: key
{{- end }}
{{- end -}}

{{- /* NetworkPolicy ingress rule letting scout.metrics.allowFrom scrape the port. */ -}}
{{- define "vorp.metricsIngressRule" -}}
{{- if and .Values.scout.metrics.enabled .Values.scout.metrics.allowFrom }}
- from:
  {{- toYaml .Values.scout.metrics.allowFrom | nindent 2 }}
  ports:
  - protocol: TCP
    port: {{ .Values.scout.metrics.port }}
{{- end }}
{{- end -}}
