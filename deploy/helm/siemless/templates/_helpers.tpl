{{/*
Expand the name of the chart.
*/}}
{{- define "siemless.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name.
*/}}
{{- define "siemless.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "siemless.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "siemless.labels" -}}
helm.sh/chart: {{ include "siemless.chart" . }}
app.kubernetes.io/part-of: siemless
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels per component. Usage:
  {{ include "siemless.selectorLabels" (dict "ctx" . "component" "backend") }}
*/}}
{{- define "siemless.selectorLabels" -}}
app.kubernetes.io/name: {{ include "siemless.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "siemless.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "siemless.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "siemless.secretName" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- include "siemless.fullname" . }}
{{- end }}
{{- end }}

{{- define "siemless.postgresql.fullname" -}}
{{- printf "%s-postgresql" (include "siemless.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "siemless.redis.fullname" -}}
{{- printf "%s-redis" (include "siemless.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "siemless.redisUrl" -}}
{{- if .Values.redis.enabled }}
{{- printf "redis://%s:6379/0" (include "siemless.redis.fullname" .) }}
{{- else }}
{{- required "externalRedis.url is required when redis.enabled=false" .Values.externalRedis.url }}
{{- end }}
{{- end }}

{{/*
Return a secret value: the explicitly provided value, else the value already
stored in the release Secret (so upgrades keep it), else a new random string.
Usage: include "siemless.secretValue" (dict "ctx" . "key" "SECRET_KEY" "value" .Values.secrets.secretKey "length" 64)
*/}}
{{- define "siemless.secretValue" -}}
{{- if .value }}
{{- .value }}
{{- else }}
{{- $existing := lookup "v1" "Secret" .ctx.Release.Namespace (include "siemless.fullname" .ctx) }}
{{- if and $existing $existing.data (hasKey $existing.data .key) }}
{{- index $existing.data .key | b64dec }}
{{- else }}
{{- randAlphaNum (int .length) }}
{{- end }}
{{- end }}
{{- end }}
