{{- define "vorp-rbac-bootstrap.labels" -}}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: vorp-rbac-bootstrap
{{- end -}}

{{- /* "true" for a Server CE cluster (ce=true): CE does not
     impersonate, so its kubeconfig identity gets neither the impersonate right
     nor group bindings. An absent key (--reuse-values) means false. */ -}}
{{- define "vorp-rbac-bootstrap.ce" -}}
{{- if .Values.ce -}}true{{- end -}}
{{- end -}}

{{- /* The ServiceAccount name: serviceAccount.name, else scout-impersonator —
     or vorpilot-ce in Server CE, whose identity impersonates nothing.
     The default lives here, not in values.yaml, so that ce can choose it; a
     release installed with the old default keeps that name either way. */ -}}
{{- define "vorp-rbac-bootstrap.saName" -}}
{{- .Values.serviceAccount.name | default (ternary "vorpilot-ce" "scout-impersonator" (eq (include "vorp-rbac-bootstrap.ce" .) "true")) -}}
{{- end -}}

{{- /* The prefix Server puts on impersonated groups. An absent key (a release
     upgraded with --reuse-values from a chart without it) means the default,
     the prefix Server uses unless told otherwise; an empty one means none. */ -}}
{{- define "vorp-rbac-bootstrap.groupPrefix" -}}
{{- $prefix := dig "groupPrefix" "vorpilot:" (.Values.impersonatedGroups | default dict) | toString -}}
{{- if hasPrefix "system:" $prefix -}}
{{- fail "impersonatedGroups.groupPrefix must not start with system: (reserved by Kubernetes; Server refuses it too)" -}}
{{- end -}}
{{- $prefix -}}
{{- end -}}

{{- /* A binding subject: (list prefix group) → the group as Server
     impersonates it. Server never sends a name in the reserved system:
     namespace (it drops such groups), so a binding to one would serve no
     VorPilot user and only widen access on the cluster — system:authenticated
     is every identity there. */ -}}
{{- define "vorp-rbac-bootstrap.subject" -}}
{{- $name := printf "%s%s" (index . 0) (index . 1) -}}
{{- if hasPrefix "system:" $name -}}
{{- fail (printf "impersonatedGroups: group %q binds %q — system: names are reserved by Kubernetes and Server never sends them" (index . 1) $name) -}}
{{- end -}}
{{- $name -}}
{{- end -}}

{{- /* A group as part of an object name. RBAC names may not contain "/" or
     "%" (full-path group names do); those become "-", and a short hash of the
     group keeps two groups that differ only there apart. */ -}}
{{- define "vorp-rbac-bootstrap.groupNamePart" -}}
{{- $safe := regexReplaceAll "[/%]" . "-" -}}
{{- if eq $safe . -}}
{{- . -}}
{{- else -}}
{{- printf "%s-%s" $safe (sha256sum . | trunc 8) -}}
{{- end -}}
{{- end -}}

{{- /* The name of a group binding (or the viewers' nodes ClusterRole) of this
     release: (list root base) → <base>-<8 hex of release namespace/name>, so
     the bindings of two releases — the agents of two hubs on one cluster, or
     the agent and a standalone release — never collide; on upgrade Helm
     creates the new binding before it deletes the old one. Within the 253
     characters of a name: a longer base is cut and keeps a hash of itself. */ -}}
{{- define "vorp-rbac-bootstrap.objectName" -}}
{{- $root := index . 0 -}}
{{- $base := index . 1 -}}
{{- $release := sha256sum (printf "%s/%s" $root.Release.Namespace $root.Release.Name) | trunc 8 -}}
{{- if le (len $base) 244 -}}
{{- printf "%s-%s" $base $release -}}
{{- else -}}
{{- printf "%s-%s-%s" (trunc 226 $base) (sha256sum $base | trunc 17) $release -}}
{{- end -}}
{{- end -}}

{{- /* Counts what a binding name would stand for: (list grants scope base group
     role) → grants["scope/base"] holds each different group and role once. The
     scope is the namespace of a RoleBinding, empty for a ClusterRoleBinding. */ -}}
{{- define "vorp-rbac-bootstrap.countGrant" -}}
{{- $grants := index . 0 -}}
{{- $key := printf "%s/%s" (index . 1) (index . 2) -}}
{{- $of := get $grants $key | default dict -}}
{{- $_ := set $of (printf "%s/%s" (index . 3) (index . 4)) true -}}
{{- $_ := set $grants $key $of -}}
{{- end -}}

{{- /* The name of a counted binding: (list root grants scope base group role).
     A group bound once is named after the group alone. A group with several
     roles carries the role in each name: a roleRef cannot be changed, so a
     name must never pass from one role to another, whatever the order of the
     list. The hash keeps names apart that are equal once joined. */ -}}
{{- define "vorp-rbac-bootstrap.grantName" -}}
{{- $base := index . 3 -}}
{{- $group := index . 4 -}}
{{- $role := index . 5 -}}
{{- if gt (len (get (index . 1) (printf "%s/%s" (index . 2) $base))) 1 -}}
{{- $base = printf "%s-%s-%s" $base (include "vorp-rbac-bootstrap.groupNamePart" $role) (sha256sum (printf "%s/%s" $group $role) | trunc 8) -}}
{{- end -}}
{{- include "vorp-rbac-bootstrap.objectName" (list (index . 0) $base) -}}
{{- end -}}

{{- define "vorp-rbac-bootstrap.saNamespace" -}}
{{- .Values.serviceAccount.namespace | default "kube-system" -}}
{{- end -}}

{{- /* "true" unless serviceAccount.create is explicitly false: a release
     upgraded with --reuse-values from a chart without the key must keep its
     SA, ClusterRole, Binding and token instead of having Helm delete them.
     Server CE exists only for that identity, so ce=true refuses
     create=false. */ -}}
{{- define "vorp-rbac-bootstrap.createServiceAccount" -}}
{{- $create := or (not (hasKey .Values.serviceAccount "create")) .Values.serviceAccount.create -}}
{{- if and (not $create) (include "vorp-rbac-bootstrap.ce" .) -}}
{{- fail "ce=true needs serviceAccount.create: in Server CE the hub's kubeconfig uses this ServiceAccount, and there are no group bindings to install without it" -}}
{{- end -}}
{{- if $create -}}true{{- end -}}
{{- end -}}
