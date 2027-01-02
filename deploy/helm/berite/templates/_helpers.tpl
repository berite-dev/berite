{{/* Object names are fixed (one release per namespace): the worker and the admission policy look them up by name. */}}

{{- define "berite.labels" -}}
app.kubernetes.io/name: berite
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{- define "berite.selector" -}}
app.kubernetes.io/name: berite
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/* repository@digest of images.<key>; a missing entry fails the render. */}}
{{- define "berite.image" -}}
{{- $i := required (printf "images.%s is missing: run deploy/helm/push-images.sh and pass its values file with -f" .key) (get .root.Values.images .key) -}}
{{- printf "%s@%s" $i.repository $i.digest -}}
{{- end }}

{{/* Scanner images: values key -> the worker's env var (compose's x-images). */}}
{{- define "berite.scanners" -}}
gitleaks: BERITE_GITLEAKS_IMAGE
betterleaks: BERITE_BETTERLEAKS_IMAGE
syft: BERITE_SYFT_IMAGE
grype: BERITE_GRYPE_IMAGE
osvScanner: BERITE_OSV_IMAGE
trivy: BERITE_TRIVY_IMAGE
grant: BERITE_GRANT_IMAGE
zap: BERITE_ZAP_IMAGE
nuclei: BERITE_NUCLEI_IMAGE
bandit: BERITE_BANDIT_IMAGE
gosec: BERITE_GOSEC_IMAGE
govulncheck: BERITE_GOVULNCHECK_IMAGE
opengrep: BERITE_OPENGREP_IMAGE
git: BERITE_GIT_IMAGE
prowler: BERITE_PROWLER_IMAGE
kubescape: BERITE_KUBESCAPE_IMAGE
{{- if ne .Values.dast.artemis "off" }}
artemis: BERITE_ARTEMIS_IMAGE
{{- end }}
{{- if eq .Values.vm.windows "on" }}
vuls: BERITE_VULS_IMAGE
{{- end }}
{{- end }}

{{/* BERITE_DAST_TARGETS: the same list that builds the net=dast egress rules */}}
{{- define "berite.dastTargets" -}}
{{- $t := list -}}
{{- range .Values.dast.targets }}{{ $t = append $t .url }}{{ end -}}
{{- join "," $t -}}
{{- end }}

{{- define "berite.bundledDB" -}}
{{- if not .Values.externalDatabase.host }}true{{ end -}}
{{- end }}

{{/*
DATABASE_URL for one role. The password is a $(VAR) reference to an env var the same container reads from berite-env,
so no password is ever in a pod spec (CI check C5). Bundled: the Service variables, so the api needs no DNS.
*/}}
{{- define "berite.dbURL" -}}
{{- $v := .root.Values -}}
{{- if include "berite.bundledDB" .root -}}
postgres://{{ .role }}:$({{ .passwordVar }})@$(BERITE_POSTGRES_SERVICE_HOST):$(BERITE_POSTGRES_SERVICE_PORT)/berite?sslmode=disable&pool_max_conns={{ .pool }}
{{- else -}}
postgres://{{ .role }}:$({{ .passwordVar }})@{{ $v.externalDatabase.host }}:{{ $v.externalDatabase.port }}/{{ $v.externalDatabase.database }}?sslmode={{ $v.externalDatabase.sslmode }}&pool_max_conns={{ .pool }}
{{- end -}}
{{- end }}

{{- define "berite.secretEnv" -}}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: berite-env
      key: {{ .key | default .name }}
      {{- if .optional }}
      optional: true
      {{- end }}
{{- end }}

{{/* Pod-level hardening for Berite's own pods (PSA restricted). */}}
{{- define "berite.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ .Values.podSecurity.runAsUser }}
runAsGroup: {{ .Values.podSecurity.runAsGroup }}
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "berite.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end }}

{{/*
A 1-hour projected token at the standard path, instead of the automounted one (which the API server extends to a
year). The client re-reads it on every request.
*/}}
{{- define "berite.tokenVolume" -}}
- name: kube-api-access
  projected:
    defaultMode: 0440
    sources:
      - serviceAccountToken:
          path: token
          expirationSeconds: 3600
      - configMap:
          name: kube-root-ca.crt
          items:
            - key: ca.crt
              path: ca.crt
      - downwardAPI:
          items:
            - path: namespace
              fieldRef:
                fieldPath: metadata.namespace
{{- end }}

{{- define "berite.tokenMount" -}}
- name: kube-api-access
  mountPath: /var/run/secrets/kubernetes.io/serviceaccount
  readOnly: true
{{- end }}

{{/* api and dbupdate share the worker's node: the RWO data claims can only be shared there. */}}
{{- define "berite.withWorker" -}}
podAffinity:
  requiredDuringSchedulingIgnoredDuringExecution:
    - topologyKey: kubernetes.io/hostname
      labelSelector:
        matchLabels:
          {{- include "berite.selector" (dict "root" . "component" "worker") | nindent 10 }}
{{- end }}

{{/* API server endpoints: the lookup at install, else kubeAPI values. Output: {"cidrs": [...], "ports": [...]} */}}
{{- define "berite.kubeAPI" -}}
{{- $cidrs := .Values.kubeAPI.cidrs -}}
{{- $ports := .Values.kubeAPI.ports -}}
{{- $s := lookup "discovery.k8s.io/v1" "EndpointSlice" "default" "kubernetes" -}}
{{- if and $s (not $cidrs) -}}
{{- range $s.endpoints }}{{ range .addresses }}{{ $cidrs = append $cidrs (printf "%s/%s" . (ternary "128" "32" (contains ":" .))) }}{{ end }}{{ end -}}
{{- range $s.ports }}{{ $ports = append $ports .port }}{{ end -}}
{{- end -}}
{{- if or (not $cidrs) (not $ports) -}}
{{- fail "kubeAPI.cidrs and kubeAPI.ports are empty and the default/kubernetes EndpointSlice lookup found nothing: set them (kubectl get endpointslice -n default kubernetes)" -}}
{{- end -}}
{{- dict "cidrs" $cidrs "ports" $ports | toJson -}}
{{- end }}

{{/* NetworkPolicy egress rule to cluster DNS */}}
{{- define "berite.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .Values.clusterDNS.namespace }}
      podSelector:
        matchLabels:
          {{- toYaml .Values.clusterDNS.podSelector | nindent 10 }}
  ports:
    - {protocol: UDP, port: 53}
    - {protocol: TCP, port: 53}
{{- end }}

{{/* Internet egress of dbupdate and the proxies (compose's `egress` network), never the link-local metadata range */}}
{{- define "berite.internetEgress" -}}
- to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except: [169.254.0.0/16]
  {{- with .ports }}
  ports:
    {{- range . }}
    - {protocol: TCP, port: {{ . }}}
    {{- end }}
  {{- end }}
{{- end }}

{{/* Install-time checks that the schema can't express. */}}
{{- define "berite.validate" -}}
{{- $ns := lookup "v1" "Namespace" "" .Release.Namespace -}}
{{- /* kube-system resolves only against a cluster (not helm template); --create-namespace makes it unlabelled */ -}}
{{- if and (not $ns) (lookup "v1" "Namespace" "" "kube-system") -}}
{{- fail (printf "namespace %s does not exist: make it with the Pod Security label first (kubectl create namespace %s, then the label command in https://docs.berite.dev/run/helm/install/); --create-namespace makes it without the label" .Release.Namespace .Release.Namespace) -}}
{{- end -}}
{{- if $ns -}}
{{- $l := $ns.metadata.labels | default dict -}}
{{- if ne (get $l "pod-security.kubernetes.io/enforce") "restricted" -}}
{{- fail (printf "namespace %s must enforce Pod Security restricted: kubectl label namespace %s pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted" .Release.Namespace .Release.Namespace) -}}
{{- end -}}
{{- end -}}
{{- range .Values.dast.targets -}}
{{- if eq .namespace $.Release.Namespace -}}
{{- fail (printf "dast.targets: %s is in Berite's own namespace %s; DAST sandboxes must not reach Berite's pods" .url .namespace) -}}
{{- end -}}
{{- end -}}
{{- range .Values.cloud.emulators -}}
{{- if eq .namespace $.Release.Namespace -}}
{{- fail (printf "cloud.emulators: %s is Berite's own namespace; cloud sandboxes must not reach Berite's pods" .namespace) -}}
{{- end -}}
{{- end -}}
{{- if and .Values.files.openprojectCA (not .Values.openproject.enabled) -}}
{{- fail "files.openprojectCA needs openproject.enabled: the worker trusts that CA only for openproject.url" -}}
{{- end -}}
{{- if and .Values.files.chatCA (not .Values.chat.url) -}}
{{- fail "files.chatCA needs chat.url: the worker trusts that CA only for chat.url" -}}
{{- end -}}
{{- if and .Values.files.taigaCA (not .Values.taiga.enabled) -}}
{{- fail "files.taigaCA needs taiga.enabled: the worker trusts that CA only for taiga.url" -}}
{{- end -}}
{{- if and .Values.externalDatabase.host (not .Values.externalDatabase.cidrs) -}}
{{- fail "externalDatabase.cidrs: set where the database is, for the egress rules" -}}
{{- end -}}
{{- end }}
