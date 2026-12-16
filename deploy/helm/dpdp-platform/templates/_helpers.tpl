{{- define "dpdp.labels" -}}
app.kubernetes.io/name: dpdp-platform
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
{{- define "dpdp.env" -}}
envFrom:
  - secretRef: { name: {{ .Values.existingSecret }} }
  - configMapRef: { name: {{ .Release.Name }}-config }
{{- end -}}
{{- define "dpdp.securityContext" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities: { drop: ["ALL"] }
  seccompProfile: { type: RuntimeDefault }
{{- end -}}
