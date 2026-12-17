{{- define "eso-keepass-webhook.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "eso-keepass-webhook.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "eso-keepass-webhook.labels" -}}
{{ include "eso-keepass-webhook.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "eso-keepass-webhook.databaseSecret" -}}
{{- required "database.secretName is required" .Values.database.secretName -}}
{{- end -}}

{{- define "eso-keepass-webhook.credentialsSecret" -}}
{{- .Values.credentials.secretName | default (include "eso-keepass-webhook.databaseSecret" .) -}}
{{- end -}}

{{- define "eso-keepass-webhook.authSecret" -}}
{{- .Values.auth.existingSecret | default (printf "%s-auth" (include "eso-keepass-webhook.fullname" .)) -}}
{{- end -}}

{{/*
Value of GOMEMLIMIT, empty for none. "auto" takes goMemLimitPercent of the memory limit, which has to be in Mi or Gi.
*/}}
{{- define "eso-keepass-webhook.goMemLimit" -}}
{{- $setting := toString .Values.goMemLimit -}}
{{- if eq $setting "auto" -}}
{{- $limit := toString ((.Values.resources.limits | default dict).memory | default "") -}}
{{- $percent := int64 .Values.goMemLimitPercent -}}
{{- if hasSuffix "Mi" $limit -}}
{{- printf "%dMiB" (div (mul (int64 (trimSuffix "Mi" $limit)) $percent) 100) -}}
{{- else if hasSuffix "Gi" $limit -}}
{{- printf "%dMiB" (div (mul (mul (int64 (trimSuffix "Gi" $limit)) 1024) $percent) 100) -}}
{{- end -}}
{{- else if ne $setting "off" -}}
{{- $setting -}}
{{- end -}}
{{- end }}
