{{- define "hawk.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "hawk.labels" -}}
app.kubernetes.io/name: hawk-ai
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* Selector labels of one component: include "hawk.selector" (list . "api") */}}
{{- define "hawk.selector" -}}
app.kubernetes.io/name: hawk-ai
app.kubernetes.io/instance: {{ (index . 0).Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end -}}

{{- define "hawk.host" -}}
{{- $host := required "host is required: the name people use, e.g. --set host=hawk.example.com" .Values.host -}}
{{- if not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $host) -}}
{{- fail (printf "host must be a lower-case DNS name such as hawk.example.com (got %q)" $host) -}}
{{- end -}}
{{- $host -}}
{{- end -}}

{{/* Replicas of api, worker and beat: none while restore.file is set (the migrate Job restores alone). */}}
{{- define "hawk.replicas" -}}
{{- $root := index . 0 -}}
{{- if $root.Values.restore.file -}}0{{- else -}}{{ index . 1 }}{{- end -}}
{{- end -}}

{{- define "hawk.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "hawk.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* nodeSelector, tolerations and the user's affinity, for pods that do not share the data volume. */}}
{{- define "hawk.scheduling" -}}
{{- with .Values.nodeSelector }}
nodeSelector:
{{ toYaml . | indent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
{{ toYaml . | indent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
{{ toYaml . | indent 2 }}
{{- end }}
{{- end -}}

{{- define "hawk.tag" -}}
{{- default .Chart.AppVersion .Values.image.tag -}}
{{- end -}}

{{/* include "hawk.image" (list . "api" .Values.image.apiDigest) */}}
{{- define "hawk.image" -}}
{{- $root := index . 0 -}}
{{- $name := index . 1 -}}
{{- $digest := index . 2 -}}
{{- if $digest -}}
{{- printf "%s-%s@%s" $root.Values.image.repository $name $digest -}}
{{- else -}}
{{- printf "%s-%s:%s" $root.Values.image.repository $name (include "hawk.tag" $root) -}}
{{- end -}}
{{- end -}}

{{- define "hawk.appSecretName" -}}
{{- default (printf "%s-app" (include "hawk.fullname" .)) .Values.appSecrets.existingSecret -}}
{{- end -}}

{{- define "hawk.connectionSecretName" -}}
{{- if and .Values.postgresql.bundled .Values.redis.bundled -}}
{{- printf "%s-connections" (include "hawk.fullname" .) -}}
{{- else -}}
{{- required "externalConnections.existingSecret is required when PostgreSQL or Redis is not bundled" .Values.externalConnections.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "hawk.claimName" -}}
{{- default (printf "%s-data" (include "hawk.fullname" .)) .Values.persistence.existingClaim -}}
{{- end -}}

{{/* The pod-level hardening every Hawk AI pod shares (uid 1000, the images' user). */}}
{{- define "hawk.podSecurity" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  runAsGroup: 1000
  fsGroup: 1000
  fsGroupChangePolicy: OnRootMismatch
  seccompProfile:
    type: RuntimeDefault
serviceAccountName: {{ include "hawk.serviceAccountName" . }}
automountServiceAccountToken: false
enableServiceLinks: false
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
{{ toYaml . | indent 2 }}
{{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
{{ toYaml . | indent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
{{ toYaml . | indent 2 }}
{{- end }}
{{- end -}}

{{- define "hawk.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  runAsNonRoot: true
  capabilities:
    drop: ["ALL"]
{{- end -}}

{{/* api, worker, beat and migrate share files: on one node when colocate (ReadWriteOnce storage). */}}
{{- define "hawk.affinity" -}}
{{- $root := index . 0 -}}
{{- if $root.Values.colocate }}
{{- $aff := deepCopy (default dict $root.Values.affinity) -}}
{{- $pa := default dict (get $aff "podAffinity") -}}
{{- $req := default list (get $pa "requiredDuringSchedulingIgnoredDuringExecution") -}}
{{- $term := dict "topologyKey" "kubernetes.io/hostname" "labelSelector" (dict "matchLabels" (dict "app.kubernetes.io/instance" $root.Release.Name "hawk.cyquake.com/shares-data" "true")) -}}
{{- $_ := set $pa "requiredDuringSchedulingIgnoredDuringExecution" (append $req $term) -}}
{{- $_ := set $aff "podAffinity" $pa }}
affinity:
{{ toYaml $aff | indent 2 }}
{{- else if $root.Values.affinity }}
affinity:
{{ toYaml $root.Values.affinity | indent 2 }}
{{- end }}
{{- end -}}

{{/* Settings and secrets of api, worker, beat and migrate (the compose file's x-hawk-environment). */}}
{{- define "hawk.appEnv" -}}
{{- $root := index . 0 -}}
{{- $component := index . 1 -}}
envFrom:
  - configMapRef:
      name: {{ include "hawk.fullname" $root }}-env
{{- if $root.Values.config.extraEnvFromSecret }}
  - secretRef:
      name: {{ $root.Values.config.extraEnvFromSecret }}
{{- end }}
env:
  - name: COMPONENT_TYPE
    value: {{ $component | quote }}
{{- end -}}

{{- define "hawk.appSecretVolumes" -}}
- name: app-secrets
  projected:
    defaultMode: 0440
    sources:
      - secret:
          name: {{ include "hawk.appSecretName" . }}
          items:
            {{- range list "secret_key" "secret_key_lock_pepper" "connector_secrets_key" "connector_secrets_kdf_salt" "enforcement_payloads_key" "onprem_bundle_signing_secret" }}
            - { key: {{ . }}, path: {{ . }} }
            {{- end }}
      - secret:
          name: {{ include "hawk.connectionSecretName" . }}
          items:
            {{- range list "database_url" "redis_url" "celery_broker_url" "celery_result_backend" }}
            - { key: {{ . }}, path: {{ . }} }
            {{- end }}
            {{- if not (and .Values.postgresql.bundled .Values.redis.bundled) }}
            {{- range .Values.externalConnections.extraKeys }}
            - { key: {{ . | quote }}, path: {{ . | quote }} }
            {{- end }}
            {{- end }}
- name: data
  persistentVolumeClaim:
    claimName: {{ include "hawk.claimName" . }}
- name: tmp
  emptyDir: {}
- name: proxy-config
  emptyDir: {}
{{- end -}}

{{- define "hawk.appMounts" -}}
- { name: app-secrets, mountPath: /run/secrets, readOnly: true }
- { name: data, mountPath: /data, subPath: data }
- { name: data, mountPath: /artifacts, subPath: artifacts }
- { name: data, mountPath: /backups, subPath: backups }
- { name: data, mountPath: /updater, subPath: updater }
- { name: data, mountPath: /run/hawk, subPath: runtime }
- { name: tmp, mountPath: /tmp }
- { name: proxy-config, mountPath: /hawk-proxy }
{{- end -}}

{{/* Filestore and other NFS shares may ignore fsGroup: give uid 1000 the shared folders (fixSharedVolumePermissions). */}}
{{- define "hawk.fixPermissions" -}}
{{- if .Values.fixSharedVolumePermissions }}
- name: fix-permissions
  image: {{ include "hawk.image" (list . "api" .Values.image.apiDigest) }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command: ["sh", "-c", "for d in data artifacts backups updater runtime; do mkdir -p /shared/$d && chown 1000:1000 /shared/$d && chmod 0700 /shared/$d; done"]
  securityContext:
    runAsUser: 0
    runAsNonRoot: false
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: ["ALL"]
      add: ["CHOWN", "FOWNER"]
  resources:
    requests: { cpu: 10m, memory: 32Mi }
    limits: { memory: 64Mi }
  volumeMounts:
    - { name: data, mountPath: /shared }
{{- end }}
{{- end -}}

{{- define "hawk.waitForSchema" -}}
- name: wait-for-schema
  image: {{ include "hawk.image" (list . "api" .Values.image.apiDigest) }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  command: ["python", "/workspace/infra/scripts/wait_for_schema.py"]
  {{- include "hawk.appEnv" (list . "api") | nindent 2 }}
  {{- include "hawk.containerSecurity" . | nindent 2 }}
  resources:
    requests: { cpu: 50m, memory: 256Mi }
    limits: { memory: 512Mi }
  volumeMounts:
    - { name: app-secrets, mountPath: /run/secrets, readOnly: true }
    - { name: data, mountPath: /run/hawk, subPath: runtime }
    - { name: tmp, mountPath: /tmp }
    - { name: data, mountPath: /data, subPath: data }
{{- end -}}
