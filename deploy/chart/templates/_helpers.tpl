{{- define "dora.labels" -}}
app.kubernetes.io/part-of: usg-dora
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "dora.componentLabels" -}}
{{ include "dora.labels" . }}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "dora.selectorLabels" -}}
app.kubernetes.io/name: {{ .name }}
{{- end -}}

{{- define "dora.image" -}}
{{ .root.Values.image.registry }}/{{ .image }}:{{ .root.Values.image.tag | default .root.Chart.AppVersion }}
{{- end -}}

{{- define "dora.migrateImage" -}}
{{ .Values.image.registry }}/{{ .Values.image.migrate }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{/* The DHCP servers stay root for the port below 1024 and raw sockets, but
     with nothing else that root can do */}}
{{- define "dora.dhcpSecurityContext" -}}
securityContext:
  allowPrivilegeEscalation: false
  capabilities:
    drop: [ALL]
    add: [NET_BIND_SERVICE, NET_RAW]
  seccompProfile:
    type: RuntimeDefault
{{- end -}}

{{- define "dora.unprivilegedSecurityContext" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  allowPrivilegeEscalation: false
  capabilities:
    drop: [ALL]
  seccompProfile:
    type: RuntimeDefault
{{- end -}}

{{- define "dora.databaseUrl" -}}
{{- if or (not .Values.db.password) (eq (toString .Values.db.password) "CHANGE_ME") -}}
{{- fail "set db.password to a strong password" -}}
{{- end -}}
postgres://{{ .Values.db.user }}:{{ .Values.db.password | urlquery }}@usg-dora-db:5432/{{ .Values.db.name }}
{{- if .Values.db.tls.secretName -}}
?sslmode=verify-full&sslrootcert=/etc/dora-db-tls/ca.crt
{{- else if not .Values.db.allowPlaintext -}}
{{- fail "PostgreSQL traffic (password and leases) would be unencrypted: set db.tls.secretName, or accept that with db.allowPlaintext=true" -}}
{{- end -}}
{{- end -}}

{{/* CA certificate the dora pods verify PostgreSQL with */}}
{{- define "dora.dbCaMount" -}}
{{- if .Values.db.tls.secretName }}
- name: db-ca
  mountPath: /etc/dora-db-tls
  readOnly: true
{{- end }}
{{- end -}}

{{- define "dora.dbCaVolume" -}}
{{- if .Values.db.tls.secretName }}
- name: db-ca
  secret:
    secretName: {{ .Values.db.tls.secretName }}
    items:
      - key: ca.crt
        path: ca.crt
{{- end }}
{{- end -}}

{{- define "dora.doraConfig" -}}
{{- if .Values.doraConfig -}}
{{ .Values.doraConfig }}
{{- else if .Values.site -}}
{{ .Files.Get (printf "sites/%s/config.yaml" .Values.site) }}
{{- else -}}
{{- fail "set either 'site' or 'doraConfig' (or pass --set-file doraConfig=path/to/config.yaml)" -}}
{{- end -}}
{{- end -}}

{{- define "dora.initMigrate" -}}
- name: migrate
  image: {{ include "dora.migrateImage" . }}
  {{- include "dora.unprivilegedSecurityContext" . | nindent 2 }}
  args: ["--dora-log", "info"]
  env:
    - name: DATABASE_URL
      valueFrom:
        secretKeyRef:
          name: dora-db
          key: DATABASE_URL
  {{- with include "dora.dbCaMount" . }}
  volumeMounts:
    {{- . | trim | nindent 4 }}
  {{- end }}
  resources:
    {{- toYaml .Values.resources.migrate | nindent 4 }}
{{- end -}}

{{- define "dora.envCommon" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: dora-db
      key: DATABASE_URL
- name: DORA_LOG
  value: info
{{- if .Values.forensicLog.path }}
- name: DORA_FORENSIC_LOG_PATH
  value: {{ .Values.forensicLog.path | quote }}
{{- end }}
{{- end -}}
