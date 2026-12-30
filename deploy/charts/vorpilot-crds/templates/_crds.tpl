{{- /*
_crds.tpl: the one source of the VorPilot hub's CustomResourceDefinitions.
This chart renders them all (crds.yaml); the hub chart links this file and
renders the ones its own flags ask for, unless another release owns them.

Each CRD carries vortilis.com/schema-revision. It grows with every change of
the schema (fields, types, validation), never with a release alone, and a
schema only ever grows: no field, version or enum value goes away, no field
becomes required, no type changes. Every hub refuses to serve on a CRD older
than the revision it needs, so a cluster shared by hubs of several versions
runs the newest schema, which every older hub can still use. Without the
annotation (installed before it existed) a hub checks the schema itself.

Every template takes (dict "labels" <map>).
*/ -}}

{{/* Schema revision per CRD; the hub's own copy of these numbers lives in
     its code, and a test keeps both in step. */}}
{{- define "vorpilot-crds.revisions" -}}
remoteclusterregistrations.agents.vortilis.com: 1
kubeaccesstokens.kubeaccess.vortilis.com: 2
kubeaccessgrants.kubeaccess.vortilis.com: 1
usergroups.identity.vortilis.com: 1
{{- end -}}

{{/* The revision of one CRD by name, as a string. */}}
{{- define "vorpilot-crds.revision" -}}
{{- index (include "vorpilot-crds.revisions" . | fromYaml) . | toString -}}
{{- end -}}

{{/* metadata shared by every CRD: (list name labels). Kept on uninstall:
     the CRD takes every object of its kind with it. */}}
{{- define "vorpilot-crds.metadata" -}}
metadata:
  name: {{ index . 0 }}
  labels:
    {{- toYaml (index . 1) | nindent 4 }}
  annotations:
    helm.sh/resource-policy: keep
    vortilis.com/schema-revision: {{ include "vorpilot-crds.revision" (index . 0) | quote }}
{{- end -}}

{{/* Agent registrations of the tunnel gateway's registry: one per connected
     cluster, in the registry namespace of the hub that serves it. */}}
{{- define "vorpilot-crds.remoteclusterregistrations" -}}
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
{{ include "vorpilot-crds.metadata" (list "remoteclusterregistrations.agents.vortilis.com" .labels) }}
spec:
  group: agents.vortilis.com
  scope: Namespaced
  names:
    plural: remoteclusterregistrations
    singular: remoteclusterregistration
    kind: RemoteClusterRegistration
    shortNames:
    - rcr
  versions:
  - name: v1alpha1
    served: true
    storage: true
    additionalPrinterColumns:
    # The agent's own name; a rename on the hub (shown by the UI instead)
    # is the next column.
    - name: Display Name
      type: string
      jsonPath: .spec.displayName
    - name: Renamed To
      type: string
      jsonPath: .metadata.annotations.agents\.vortilis\.com/display-name-override
    - name: Phase
      type: string
      jsonPath: .status.phase
    - name: Age
      type: date
      jsonPath: .metadata.creationTimestamp
    subresources:
      status: {}
    schema:
      openAPIV3Schema:
        type: object
        required: [spec]
        x-kubernetes-validations:
        - rule: '!has(oldSelf.status) || has(self.status)'
          message: status may not be removed once assigned
        - rule: >-
            (has(oldSelf.status) && (has(oldSelf.status.phase) || has(oldSelf.status.lifecycleGeneration))) ||
            !has(self.status) ||
            (has(self.status.phase) && self.status.phase == 'Pending' &&
            (!has(self.status.lifecycleGeneration) || self.status.lifecycleGeneration == 1 || self.status.lifecycleGeneration == 2)) ||
            (has(self.status.phase) && self.status.phase == 'Revoked' &&
            has(self.status.lifecycleGeneration) && self.status.lifecycleGeneration == 2)
          message: the first lifecycle status must be Pending at generation 1 or 2, or Revoked at generation 2
        properties:
          spec:
            type: object
            required: [schemaVersion, clusterId, provider, displayName, routeHost, identity, visibility, metadata, secretRef]
            x-kubernetes-validations:
            - rule: self.clusterId == oldSelf.clusterId
              message: clusterId is immutable
            - rule: self.provider == oldSelf.provider
              message: provider is immutable
            - rule: self.routeHost == oldSelf.routeHost
              message: routeHost is immutable
            - rule: >-
                (self.identity == oldSelf.identity && self.secretRef == oldSelf.secretRef &&
                ((!has(oldSelf.identityRevision) && !has(self.identityRevision)) ||
                (!has(oldSelf.identityRevision) && self.identityRevision == 1) ||
                (has(oldSelf.identityRevision) && self.identityRevision == oldSelf.identityRevision))) ||
                (self.identity.clusterFingerprint == oldSelf.identity.clusterFingerprint &&
                ((self.identity.installationIdHash != oldSelf.identity.installationIdHash && self.secretRef != oldSelf.secretRef) ||
                (self.identity.installationIdHash == oldSelf.identity.installationIdHash && self.secretRef == oldSelf.secretRef)) &&
                ((!has(oldSelf.identityRevision) && self.identityRevision == 2) ||
                (has(oldSelf.identityRevision) && self.identityRevision == oldSelf.identityRevision + 1)))
              message: identity recovery must preserve the fingerprint and increment identityRevision, replacing both installation hash and claim reference together when the installation changes
            - rule: '!has(oldSelf.agentCredentialRef) || self.agentCredentialRef == oldSelf.agentCredentialRef'
              message: agentCredentialRef may be assigned once and is then immutable
            - rule: '!has(oldSelf.accessCredentialRef) || self.accessCredentialRef == oldSelf.accessCredentialRef'
              message: accessCredentialRef may be assigned once and is then immutable
            properties:
              schemaVersion:
                type: integer
                format: int32
                enum: [1]
              clusterId:
                type: string
                minLength: 11
                maxLength: 63
                pattern: '^rc-[a-z0-9]([-a-z0-9]*[a-z0-9])$'
              provider:
                type: string
                enum: [agent]
              displayName:
                type: string
                minLength: 1
                maxLength: 253
              routeHost:
                type: string
                minLength: 1
                maxLength: 253
                pattern: '^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$'
              identity:
                type: object
                required: [installationIdHash, clusterFingerprint]
                properties:
                  installationIdHash:
                    type: string
                    pattern: '^[a-z2-7]{52}$'
                  clusterFingerprint:
                    type: string
                    minLength: 8
                    maxLength: 512
              identityRevision:
                type: integer
                format: int64
                minimum: 1
              visibility:
                type: object
                required: [schemaVersion, mode]
                properties:
                  schemaVersion:
                    type: integer
                    format: int32
                    enum: [1]
                  mode:
                    type: string
                    enum: [unspecified, all-authenticated, groups, admin-only]
                  groups:
                    type: array
                    maxItems: 64
                    # Kubernetes structural schemas model this as a set. Using
                    # JSON Schema uniqueItems is forbidden because validation
                    # would have quadratic runtime complexity.
                    x-kubernetes-list-type: set
                    items:
                      type: string
                      minLength: 1
                      maxLength: 253
              metadata:
                type: object
                required: [schemaVersion]
                properties:
                  schemaVersion:
                    type: integer
                    format: int32
                    enum: [1]
                  attributes:
                    type: object
                    maxProperties: 32
                    x-kubernetes-validations:
                    - rule: self.all(key, key.size() <= 253)
                      message: attribute keys must not exceed 253 characters
                    additionalProperties:
                      type: string
                      maxLength: 512
              secretRef:
                type: object
                required: [name]
                properties:
                  name:
                    type: string
                    minLength: 1
                    maxLength: 63
                    pattern: '^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
              agentCredentialRef:
                type: object
                required: [name]
                properties:
                  name:
                    type: string
                    minLength: 1
                    maxLength: 63
                    pattern: '^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
              accessCredentialRef:
                type: object
                required: [name]
                properties:
                  name:
                    type: string
                    minLength: 1
                    maxLength: 63
                    pattern: '^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'
          status:
            type: object
            x-kubernetes-validations:
            - rule: >-
                (!has(oldSelf.lifecycleGeneration) && (!has(self.lifecycleGeneration) || self.lifecycleGeneration == 1 || self.lifecycleGeneration == 2)) ||
                (has(oldSelf.lifecycleGeneration) && has(self.lifecycleGeneration) &&
                (self.lifecycleGeneration == oldSelf.lifecycleGeneration || self.lifecycleGeneration == oldSelf.lifecycleGeneration + 1))
              message: lifecycleGeneration may only stay unchanged or advance by one
            - rule: >-
                !((!has(oldSelf.phase) || oldSelf.phase != 'Revoked') && has(self.phase) && self.phase == 'Revoked') ||
                (has(self.lifecycleGeneration) && ((!has(oldSelf.lifecycleGeneration) && self.lifecycleGeneration == 2) ||
                (has(oldSelf.lifecycleGeneration) && self.lifecycleGeneration == oldSelf.lifecycleGeneration + 1)))
              message: entering Revoked must advance lifecycleGeneration
            - rule: >-
                !(has(oldSelf.phase) && has(self.phase) && oldSelf.phase != 'Pending' && self.phase == 'Pending') ||
                (has(self.lifecycleGeneration) && ((!has(oldSelf.lifecycleGeneration) && self.lifecycleGeneration == 2) ||
                (has(oldSelf.lifecycleGeneration) && self.lifecycleGeneration == oldSelf.lifecycleGeneration + 1)))
              message: a transition from a non-Pending phase to Pending must advance lifecycleGeneration
            - rule: '!has(oldSelf.phase) || has(self.phase)'
              message: phase may not be removed once assigned
            - rule: >-
                !(has(oldSelf.phase) && oldSelf.phase == 'Revoked') ||
                (has(self.phase) && (self.phase == 'Revoked' || self.phase == 'Pending'))
              message: Revoked may only remain Revoked or recover to Pending
            - rule: >-
                !((!has(oldSelf.lifecycleGeneration) && has(self.lifecycleGeneration) && self.lifecycleGeneration == 2) ||
                (has(oldSelf.lifecycleGeneration) && has(self.lifecycleGeneration) && self.lifecycleGeneration == oldSelf.lifecycleGeneration + 1)) ||
                (((!has(oldSelf.phase) || oldSelf.phase != 'Revoked') && has(self.phase) && self.phase == 'Revoked') ||
                (has(self.phase) && self.phase == 'Pending'))
              message: lifecycleGeneration may advance only for revocation or recovery to Pending
            properties:
              phase:
                type: string
                enum: [Pending, Active, Revoked, Error]
              observedGeneration:
                type: integer
                format: int64
              lifecycleGeneration:
                type: integer
                format: int64
                minimum: 1
              conditions:
                type: array
                x-kubernetes-list-type: map
                x-kubernetes-list-map-keys: [type]
                items:
                  type: object
                  required: [type, status, reason, message, lastTransitionTime]
                  properties:
                    type:
                      type: string
                    status:
                      type: string
                      enum: ["True", "False", Unknown]
                    reason:
                      type: string
                    message:
                      type: string
                      maxLength: 1024
                    lastTransitionTime:
                      type: string
                      format: date-time
{{- end -}}

{{/* kubectl access through the hub: personal tokens. A token object holds
     the SHA-256 of the token's secret, never the secret. Whoever can create
     one can act as any user, so the resource is not aggregated into the
     built-in edit or admin roles: only the hub's ServiceAccount writes it,
     and the kube-proxy reads it and records each token's last use in its
     status. The spec is immutable; only status changes after creation. */}}
{{- define "vorpilot-crds.kubeaccesstokens" -}}
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
{{ include "vorpilot-crds.metadata" (list "kubeaccesstokens.kubeaccess.vortilis.com" .labels) }}
spec:
  group: kubeaccess.vortilis.com
  scope: Namespaced
  names:
    plural: kubeaccesstokens
    singular: kubeaccesstoken
    kind: KubeAccessToken
    shortNames:
    - kat
  versions:
  - name: v1alpha1
    served: true
    storage: true
    subresources:
      status: {}
    additionalPrinterColumns:
    - name: User
      type: string
      jsonPath: .spec.user
    - name: Label
      type: string
      jsonPath: .spec.label
    - name: Last used
      type: date
      jsonPath: .status.lastUsedAt
    - name: Expires
      type: date
      jsonPath: .spec.expiresAt
    - name: Age
      type: date
      jsonPath: .metadata.creationTimestamp
    schema:
      openAPIV3Schema:
        type: object
        required: ["spec"]
        properties:
          spec:
            type: object
            required: ["user", "tokenHash"]
            x-kubernetes-validations:
            - rule: "self == oldSelf"
              message: "spec is immutable"
            properties:
              user:
                type: string
                minLength: 1
                maxLength: 512
              tokenHash:
                type: string
                pattern: "^[0-9a-f]{64}$"
              label:
                type: string
                maxLength: 64
              expiresAt:
                type: string
                format: date-time
          status:
            type: object
            properties:
              lastUsedAt:
                type: string
                format: date-time
              lastUsedIP:
                type: string
                maxLength: 64
              lastUsedUserAgent:
                type: string
                maxLength: 256
              # The last time a stream of the token (exec, logs -f, get -w) was
              # seen open: it holds the user's seat, not the idle expiry.
              streamSeenAt:
                type: string
                format: date-time
{{- end -}}

{{/* kubectl access through the hub: per-user grants, the user's group
     snapshot and lease. Same write rule and immutable spec as the tokens. */}}
{{- define "vorpilot-crds.kubeaccessgrants" -}}
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
{{ include "vorpilot-crds.metadata" (list "kubeaccessgrants.kubeaccess.vortilis.com" .labels) }}
spec:
  group: kubeaccess.vortilis.com
  scope: Namespaced
  names:
    plural: kubeaccessgrants
    singular: kubeaccessgrant
    kind: KubeAccessGrant
    shortNames:
    - kag
  versions:
  - name: v1alpha1
    served: true
    storage: true
    subresources:
      status: {}
    additionalPrinterColumns:
    - name: User
      type: string
      jsonPath: .spec.user
    - name: Lease until
      type: date
      jsonPath: .status.leaseExpiresAt
    - name: Last activity
      type: date
      jsonPath: .status.lastActivityAt
    - name: Age
      type: date
      jsonPath: .metadata.creationTimestamp
    schema:
      openAPIV3Schema:
        type: object
        required: ["spec"]
        properties:
          spec:
            type: object
            required: ["user"]
            x-kubernetes-validations:
            - rule: "self == oldSelf"
              message: "spec is immutable"
            properties:
              user:
                type: string
                minLength: 1
                maxLength: 512
          status:
            type: object
            properties:
              groups:
                type: array
                maxItems: 1024
                items:
                  type: string
                  maxLength: 1024
              groupsHash:
                type: string
                maxLength: 128
              renewedAt:
                type: string
                format: date-time
              leaseExpiresAt:
                type: string
                format: date-time
              lastActivityAt:
                type: string
                format: date-time
              # From the user's UserGroups object (identity.vortilis.com),
              # written by the hub's leader: kubectl turned off, and the object
              # applied.
              disabled:
                type: boolean
              userGroupsUID:
                type: string
                maxLength: 128
              userGroupsGeneration:
                type: integer
                format: int64
{{- end -}}

{{/* UserGroups: one object per user, named ug-<the first 40 hex digits of
     the SHA-256 of spec.user>, written by the admin's own reconciler with the
     user's groups and whether kubectl is off for the user. Its groups are the
     user's groups in the whole hub; the hub's leader sets the status. Writing
     these objects decides every user's permissions on every cluster, so the
     resource is not aggregated into the built-in roles. */}}
{{- define "vorpilot-crds.usergroups" -}}
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
{{ include "vorpilot-crds.metadata" (list "usergroups.identity.vortilis.com" .labels) }}
spec:
  group: identity.vortilis.com
  scope: Namespaced
  names:
    plural: usergroups
    singular: usergroups
    kind: UserGroups
    listKind: UserGroupsList
    shortNames:
    - ug
  versions:
  - name: v1alpha1
    served: true
    storage: true
    subresources:
      status: {}
    additionalPrinterColumns:
    - name: User
      type: string
      jsonPath: .spec.user
    - name: kubectl disabled
      type: boolean
      jsonPath: .spec.kubectlDisabled
    - name: State
      type: string
      jsonPath: .status.state
    - name: Applied
      type: date
      jsonPath: .status.appliedAt
    - name: Age
      type: date
      jsonPath: .metadata.creationTimestamp
    schema:
      openAPIV3Schema:
        type: object
        required: ["spec"]
        properties:
          spec:
            type: object
            required: ["user"]
            x-kubernetes-validations:
            - rule: "self.user == oldSelf.user"
              message: "spec.user is immutable"
            properties:
              user:
                type: string
                minLength: 1
                maxLength: 512
              groups:
                type: array
                maxItems: 1024
                items:
                  type: string
                  minLength: 1
                  maxLength: 1024
              kubectlDisabled:
                type: boolean
              # Any change of the spec renews the user's lease once, as soon as
              # the hub has a seat for them (status.message says it waits); a
              # reconciler confirms unchanged groups by writing the time here.
              confirmedAt:
                type: string
                format: date-time
          status:
            type: object
            properties:
              observedGeneration:
                type: integer
                format: int64
              appliedAt:
                type: string
                format: date-time
              state:
                type: string
                enum: ["Applied", "Waiting", "Invalid"]
              message:
                type: string
                maxLength: 1024
{{- end -}}
