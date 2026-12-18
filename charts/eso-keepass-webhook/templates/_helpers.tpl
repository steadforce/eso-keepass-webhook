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
Value of GOMEMLIMIT, empty for none. "off" disables it; an unquoted off in a values file is the boolean false, which
disables it as well. "auto" takes goMemLimitPercent of the memory limit, which has to be in Mi or Gi
(a fraction such as 1.5Gi is fine; the result is rounded down to whole MiB).
*/}}
{{- define "eso-keepass-webhook.goMemLimit" -}}
{{- $setting := toString .Values.goMemLimit -}}
{{- if eq $setting "auto" -}}
{{- $limit := toString (((.Values.resources | default dict).limits | default dict).memory | default "") -}}
{{- $percent := float64 .Values.goMemLimitPercent -}}
{{- if regexMatch "^[0-9]+(\\.[0-9]+)?(Mi|Gi)$" $limit -}}
{{- $mib := float64 (trimSuffix "Mi" (trimSuffix "Gi" $limit)) -}}
{{- if hasSuffix "Gi" $limit }}{{ $mib = mulf $mib 1024 }}{{ end -}}
{{- printf "%dMiB" (int64 (floor (divf (mulf $mib $percent) 100))) -}}
{{- end -}}
{{- else if not (has $setting (list "off" "false")) -}}
{{- $setting -}}
{{- end -}}
{{- end }}

{{- define "eso-keepass-webhook.portName" -}}
{{- ternary "https" "http" (.Values.tls.enabled | default false) -}}
{{- end -}}

{{- define "eso-keepass-webhook.tlsSecret" -}}
{{- if .Values.tls.certManager.enabled -}}
{{- printf "%s-tls" (include "eso-keepass-webhook.fullname" .) -}}
{{- else -}}
{{- required "tls.secretName is required when tls.enabled is true and tls.certManager.enabled is false" .Values.tls.secretName -}}
{{- end -}}
{{- end -}}

{{/*
Annotations of one resource: commonAnnotations plus the annotations of that kind of resource, which win on a clash.
Called with a dict of "root" (the top-level context) and "extra" (the resource's own map). Empty when there are none.
*/}}
{{- define "eso-keepass-webhook.annotations" -}}
{{- /* Assign key by key: merge treats an empty string as unset, so a resource could not blank an inherited annotation. */ -}}
{{- $all := deepCopy (.root.Values.commonAnnotations | default dict) -}}
{{- range $key, $value := (.extra | default dict) }}{{ $_ := set $all $key $value }}{{ end -}}
{{- if $all }}{{ toYaml $all }}{{ end -}}
{{- end -}}
