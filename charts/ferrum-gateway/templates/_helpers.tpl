{{/*
Ferrum Edge core-gateway chart helpers.

Design notes:
- Templates intentionally fail at render time for invalid or unsafe settings so
  an un-bootable pod (missing DB URL / JWT secret, or a non-loopback plaintext
  admin bind the binary hard-fails on in database/cp modes) is never rendered.
- Secret material is never rendered into ConfigMaps and never inlined into logs;
  credentials flow only through env values or Secret references the operator owns.
*/}}

{{- define "ferrum-gateway.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ferrum-gateway.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Render a non-negative int64 as a fixed-width binary string. Widths used by
     this chart are 16 (one IPv6 hextet) and 32 (one IPv4 address). */}}
{{- define "ferrum-gateway.unsignedBinaryBits" -}}
{{- $value := .value | int64 -}}
{{- $width := .width | int -}}
{{- $divisor := 1 | int64 -}}
{{- range until (sub $width 1 | int) -}}{{- $divisor = mul $divisor 2 -}}{{- end -}}
{{- $bits := "" -}}
{{- range until $width -}}
{{- if ge $value $divisor -}}
{{- $bits = printf "%s1" $bits -}}
{{- $value = sub $value $divisor -}}
{{- else -}}
{{- $bits = printf "%s0" $bits -}}
{{- end -}}
{{- if gt $divisor 1 -}}{{- $divisor = div $divisor 2 -}}{{- end -}}
{{- end -}}
{{- $bits -}}
{{- end -}}

{{- define "ferrum-gateway.ipv4Bits" -}}
{{- include "ferrum-gateway.unsignedBinaryBits" (dict "value" (. | int64) "width" 32) -}}
{{- end -}}

{{- define "ferrum-gateway.ipv6Bits" -}}
{{- $hextets := include "ferrum-gateway.ipv6Hextets" (. | toString) -}}
{{- $bits := "" -}}
{{- if $hextets -}}
{{- range $part := splitList "," $hextets -}}
{{- $bits = printf "%s%s" $bits (include "ferrum-gateway.unsignedBinaryBits" (dict "value" ($part | int64) "width" 16)) -}}
{{- end -}}
{{- end -}}
{{- $bits -}}
{{- end -}}

{{/*
Suffixed names must leave room for the suffix BEFORE truncation, otherwise a
fullname already at the 63-char DNS-label limit drops the suffix and two
Services collide. Truncate the base to (63 - len(suffix)) first, then append.
*/}}
{{- define "ferrum-gateway.suffixedName" -}}
{{- $suffix := .suffix -}}
{{- $base := .base | trunc (int (sub 63 (len $suffix))) | trimSuffix "-" -}}
{{- printf "%s%s" $base $suffix | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ferrum-gateway.cpGrpcServiceName" -}}
{{- include "ferrum-gateway.suffixedName" (dict "base" (include "ferrum-gateway.fullname" .) "suffix" "-grpc") -}}
{{- end -}}

{{- define "ferrum-gateway.adminServiceName" -}}
{{- include "ferrum-gateway.suffixedName" (dict "base" (include "ferrum-gateway.fullname" .) "suffix" "-admin") -}}
{{- end -}}

{{- define "ferrum-gateway.configMapName" -}}
{{- include "ferrum-gateway.suffixedName" (dict "base" (include "ferrum-gateway.fullname" .) "suffix" "-config") -}}
{{- end -}}

{{- define "ferrum-gateway.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ferrum-gateway.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ferrum-gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "ferrum-gateway.labels" -}}
{{- $ctx := . -}}
{{- $component := "gateway" -}}
{{- if kindIs "map" . -}}
{{- if hasKey . "root" -}}
{{- $ctx = .root -}}
{{- end -}}
{{- if hasKey . "component" -}}
{{- $component = .component -}}
{{- end -}}
{{- end -}}
helm.sh/chart: {{ include "ferrum-gateway.chart" $ctx }}
{{ include "ferrum-gateway.selectorLabels" $ctx }}
app.kubernetes.io/part-of: ferrum-edge
app.kubernetes.io/component: {{ $component }}
{{- if $ctx.Chart.AppVersion }}
app.kubernetes.io/version: {{ $ctx.Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ $ctx.Release.Service }}
{{- with $ctx.Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "ferrum-gateway.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "ferrum-gateway.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.image" -}}
{{- $tag := .Values.image.tag | default .Chart.AppVersion -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}

{{/* File-mode config path (kept in sync with the ConfigMap mount). */}}
{{- define "ferrum-gateway.fileConfigPath" -}}
{{- $file := .Values.file | default dict -}}
{{- $dir := $file.mountPath | default "/etc/ferrum/config" -}}
{{- printf "%s/%s" (trimSuffix "/" $dir) ($file.fileName | default "config.yaml") -}}
{{- end -}}

{{/* Admin plaintext HTTP port (0 disables plaintext admin). */}}
{{- define "ferrum-gateway.adminHttpPort" -}}
{{- $ports := .Values.ports | default dict -}}
{{- if hasKey $ports "adminHttp" -}}{{- $ports.adminHttp -}}{{- else -}}9000{{- end -}}
{{- end -}}

{{/* Admin HTTPS port (0 disables admin HTTPS). */}}
{{- define "ferrum-gateway.adminHttpsPort" -}}
{{- $ports := .Values.ports | default dict -}}
{{- if hasKey $ports "adminHttps" -}}{{- $ports.adminHttps -}}{{- else -}}9443{{- end -}}
{{- end -}}

{{/* "true" when HTTP/3 (QUIC) is enabled through the supported env passthrough.
     FERRUM_ENABLE_HTTP3 is not a chart first-class value, so operators set it via
     env/extraEnv; when true (parsed like the binary's bool: trimmed, lowercased,
     "true"/"1") the serving modes start a QUIC listener on FERRUM_PROXY_HTTPS_PORT
     (docs/http3.md, src/modes/{database,file,data_plane}.rs). The proxy Service
     must then publish that HTTPS port on UDP or kube-proxy won't forward QUIC.
     valueFrom-sourced extraEnv values can't be inspected here — those installs
     must hand-add the UDP Service port (documented in values.yaml/README). */}}
{{- define "ferrum-gateway.http3Enabled" -}}
{{- $enabled := false -}}
{{- $env := .Values.env | default dict -}}
{{- if hasKey $env "FERRUM_ENABLE_HTTP3" -}}
{{- if has (lower (trim (toString (get $env "FERRUM_ENABLE_HTTP3")))) (list "true" "1") -}}{{- $enabled = true -}}{{- end -}}
{{- end -}}
{{- range $entry := .Values.extraEnv | default list -}}
{{- if and (eq (toString $entry.name) "FERRUM_ENABLE_HTTP3") (has (lower (trim (toString ($entry.value | default "")))) (list "true" "1")) -}}{{- $enabled = true -}}{{- end -}}
{{- end -}}
{{- if $enabled -}}true{{- end -}}
{{- end -}}

{{/* Listener predicates (issue #7787): "true" when the gateway process
     actually binds that listener. The single source of truth for the
     Deployment's container ports, the proxy and admin Services, and the
     NetworkPolicy, so none of them declares a port nothing listens on.
     - cp mode runs no proxy (src/modes/control_plane.rs), so no proxy listener.
     - file/database start the HTTPS proxy listener only when frontend TLS
       material is configured (src/modes/{file,database}.rs: "TLS not configured
       - HTTPS listener disabled"). The pair may come from the first-class
       mounted Secret or from supported FERRUM_FRONTEND_TLS_{CERT,KEY}_SOURCE
       envs (including resolver-suffixed and valueFrom forms). A dp binds it
       whenever the port is nonzero (empty dynamic slot hot-swapped with
       CP-delivered Gateway TLS, src/modes/data_plane.rs).
     - HTTP/3 (QUIC) rides UDP on the HTTPS port and starts only with the HTTPS
       listener.
     - Every mode starts the admin HTTPS listener only with admin TLS. */}}
{{- define "ferrum-gateway.proxyHttpListenerActive" -}}
{{- $ports := .Values.ports | default dict -}}
{{- if and (ne .Values.mode "cp") (hasKey $ports "proxyHttp") (ne ($ports.proxyHttp | toString) "0") -}}true{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.proxyHttpsListenerActive" -}}
{{- $ports := .Values.ports | default dict -}}
{{- $frontendTls := (.Values.tls | default dict).frontend | default dict -}}
{{- $frontendTlsSet := include "ferrum-gateway.serverTlsConfigured" (dict "root" . "surface" $frontendTls "certSource" "FERRUM_FRONTEND_TLS_CERT_SOURCE" "keySource" "FERRUM_FRONTEND_TLS_KEY_SOURCE") -}}
{{- $httpsListenerActive := or $frontendTlsSet (eq .Values.mode "dp") -}}
{{- if and (ne .Values.mode "cp") (hasKey $ports "proxyHttps") (ne ($ports.proxyHttps | toString) "0") $httpsListenerActive -}}true{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.proxyHttp3ListenerActive" -}}
{{- if and (eq (include "ferrum-gateway.proxyHttpsListenerActive" .) "true") (eq (include "ferrum-gateway.http3Enabled" .) "true") -}}true{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.adminHttpsListenerActive" -}}
{{- $ports := .Values.ports | default dict -}}
{{- $adminTls := (.Values.tls | default dict).admin | default dict -}}
{{- $adminTlsSet := include "ferrum-gateway.serverTlsConfigured" (dict "root" . "surface" $adminTls "certSource" "FERRUM_ADMIN_TLS_CERT_SOURCE" "keySource" "FERRUM_ADMIN_TLS_KEY_SOURCE") -}}
{{- if and (hasKey $ports "adminHttps") (ne ($ports.adminHttps | toString) "0") $adminTlsSet -}}true{{- end -}}
{{- end -}}

{{/* "true" when the pod may hand the binary a ferrum.conf. That file can set TLS
     paths the chart cannot read, so the Deployment keeps declaring the HTTPS
     container ports there as it did before issue #7787 (named probes or
     Services may target them). It counts FERRUM_CONF_PATH in env or extraEnv,
     its external-secret resolver suffixes (_VAULT/_AWS/_AZURE/_GCP/_FILE), a
     secretFileMounts entry for it, and an extraVolumeMounts (or explicit
     secretFileMounts mountPath) mount covering one of the paths the binary discovers on its own (src/cli.rs
     resolve_settings_path: ./ferrum.conf, ./config/ferrum.conf under the image
     WORKDIR /app, and /etc/ferrum/ferrum.conf). A ferrum.conf baked into a
     custom image is invisible to Helm. The Services and Alt-Svc env keep
     following the listener predicates. */}}
{{- define "ferrum-gateway.confFileConfigured" -}}
{{- $set := false -}}
{{- $base := "FERRUM_CONF_PATH" -}}
{{- $suffixed := list -}}
{{- range $sfx := list "_VAULT" "_AWS" "_AZURE" "_GCP" "_FILE" -}}
{{- $suffixed = append $suffixed (printf "%s%s" $base $sfx) -}}
{{- end -}}
{{- range $name, $value := .Values.env | default dict -}}
{{- if has $name $suffixed -}}{{- $set = true -}}{{- end -}}
{{- if and (eq $name $base) (trim (toString $value)) -}}{{- $set = true -}}{{- end -}}
{{- end -}}
{{- range $entry := .Values.extraEnv | default list -}}
{{- $name := toString $entry.name -}}
{{- if has $name $suffixed -}}{{- $set = true -}}{{- end -}}
{{- if and (eq $name $base) (or $entry.valueFrom (trim (toString ($entry.value | default "")))) -}}{{- $set = true -}}{{- end -}}
{{- end -}}
{{- range $mount := .Values.secretFileMounts | default list -}}
{{- if eq (toString $mount.name) $base -}}{{- $set = true -}}{{- end -}}
{{- end -}}
{{- $discovered := list "/app/ferrum.conf" "/app/config/ferrum.conf" "/etc/ferrum/ferrum.conf" -}}
{{- $mounts := concat (.Values.extraVolumeMounts | default list) (.Values.secretFileMounts | default list) -}}
{{- range $mount := $mounts -}}
{{- $path := clean (toString ($mount.mountPath | default "")) -}}
{{- if hasPrefix "/" $path -}}
{{- range $candidate := $discovered -}}
{{- if or (eq $path "/") (eq $candidate $path) (hasPrefix (printf "%s/" $path) $candidate) -}}{{- $set = true -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $set -}}true{{- end -}}
{{- end -}}

{{/* Container-port predicates: the listener predicates, widened to the port
     value alone (minus cp's proxy ports) when a ferrum.conf may supply TLS. */}}
{{- define "ferrum-gateway.proxyHttpsContainerPort" -}}
{{- $ports := .Values.ports | default dict -}}
{{- $confFile := eq (include "ferrum-gateway.confFileConfigured" .) "true" -}}
{{- $portSet := and (ne .Values.mode "cp") (hasKey $ports "proxyHttps") (ne ($ports.proxyHttps | toString) "0") -}}
{{- if or (eq (include "ferrum-gateway.proxyHttpsListenerActive" .) "true") (and $confFile $portSet) -}}true{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.proxyHttp3ContainerPort" -}}
{{- if and (eq (include "ferrum-gateway.proxyHttpsContainerPort" .) "true") (eq (include "ferrum-gateway.http3Enabled" .) "true") -}}true{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.adminHttpsContainerPort" -}}
{{- $ports := .Values.ports | default dict -}}
{{- $confFile := eq (include "ferrum-gateway.confFileConfigured" .) "true" -}}
{{- $portSet := and (hasKey $ports "adminHttps") (ne ($ports.adminHttps | toString) "0") -}}
{{- if or (eq (include "ferrum-gateway.adminHttpsListenerActive" .) "true") (and $confFile $portSet) -}}true{{- end -}}
{{- end -}}

{{/* "true" when the proxy Service publishes the HTTPS port on UDP for QUIC.
     Single source of truth for templates/service.yaml (the https-quic port) and
     the Alt-Svc advertisement env (ferrum-gateway.http3AdvertisedPortEnv). */}}
{{- define "ferrum-gateway.http3ServicePublished" -}}
{{- if and .Values.service.enabled (eq (include "ferrum-gateway.proxyHttp3ListenerActive" .) "true") -}}true{{- end -}}
{{- end -}}

{{/* FERRUM_HTTP3_ADVERTISED_PORT (issue #7611). The proxy advertises HTTP/3 as
     Alt-Svc: h3=":<port>"; without this it names the container bind port
     (ports.proxyHttps, 8443), which the Service does not expose (it publishes
     UDP service.httpsPort, 443). When the chart publishes the QUIC Service port
     it advertises that Service port. An operator-supplied
     FERRUM_HTTP3_ADVERTISED_PORT in env/extraEnv (a load balancer or NodePort
     exposing yet another port) wins, so the chart renders nothing then. That
     includes an external-secret resolver suffix (_VAULT/_AWS/_AZURE/_GCP/_FILE)
     or a secretFileMounts entry: those resolve into the base var before config
     load, and a second, chart-rendered source would abort startup. */}}
{{- define "ferrum-gateway.http3AdvertisedPortEnv" -}}
{{- $base := "FERRUM_HTTP3_ADVERTISED_PORT" -}}
{{- $names := list $base -}}
{{- range $sfx := list "_VAULT" "_AWS" "_AZURE" "_GCP" "_FILE" -}}
{{- $names = append $names (printf "%s%s" $base $sfx) -}}
{{- end -}}
{{- $userSet := false -}}
{{- range $name, $_ := .Values.env | default dict -}}
{{- if has $name $names -}}{{- $userSet = true -}}{{- end -}}
{{- end -}}
{{- range $entry := .Values.extraEnv | default list -}}
{{- if has (toString $entry.name) $names -}}{{- $userSet = true -}}{{- end -}}
{{- end -}}
{{- range $mount := .Values.secretFileMounts | default list -}}
{{- if eq (toString $mount.name) $base -}}{{- $userSet = true -}}{{- end -}}
{{- end -}}
{{- if and (eq (include "ferrum-gateway.http3ServicePublished" .) "true") (not $userSet) }}
- name: FERRUM_HTTP3_ADVERTISED_PORT
  value: {{ .Values.service.httpsPort | default 443 | quote }}
{{- end }}
{{- end -}}

{{/* "true" when a TLS *_SOURCE variable is supplied through env/extraEnv or
     through one of Ferrum's external-secret resolver suffixes. A matching
     secretFileMounts base emits <name>_FILE and resolves into the same source
     variable before EnvConfig is parsed, so it counts too. Literal empty values
     do not configure a source; valueFrom entries are conservatively treated as
     configured because their runtime value is intentionally opaque to Helm. */}}
{{- define "ferrum-gateway.tlsSourceConfigured" -}}
{{- $root := .root -}}
{{- $base := .name -}}
{{- $configured := false -}}
{{- $candidates := list $base -}}
{{- range $suffix := list "_VAULT" "_AWS" "_AZURE" "_GCP" "_FILE" -}}
{{- $candidates = append $candidates (printf "%s%s" $base $suffix) -}}
{{- end -}}
{{- $env := $root.Values.env | default dict -}}
{{- range $name := $candidates -}}
{{- if and (hasKey $env $name) (ne (trim (toString (get $env $name))) "") -}}
{{- $configured = true -}}
{{- end -}}
{{- end -}}
{{- range $entry := $root.Values.extraEnv | default list -}}
{{- $name := toString ($entry.name | default "") -}}
{{- $hasValue := and (hasKey $entry "value") (ne (trim (toString (get $entry "value"))) "") -}}
{{- $hasValueFrom := and (hasKey $entry "valueFrom") (not (empty (get $entry "valueFrom"))) -}}
{{- if and (has $name $candidates) (or $hasValue $hasValueFrom) -}}
{{- $configured = true -}}
{{- end -}}
{{- end -}}
{{- range $mount := $root.Values.secretFileMounts | default list -}}
{{- if eq (toString ($mount.name | default "")) $base -}}
{{- $configured = true -}}
{{- end -}}
{{- end -}}
{{- if $configured -}}true{{- end -}}
{{- end -}}

{{/* "true" when a server TLS surface has a complete cert/key pair from either
     its first-class Secret mount or the matching supported *_SOURCE envs. */}}
{{- define "ferrum-gateway.serverTlsConfigured" -}}
{{- $surface := .surface | default dict -}}
{{- $pathPair := and $surface.enabled $surface.secretName -}}
{{- $certSource := include "ferrum-gateway.tlsSourceConfigured" (dict "root" .root "name" .certSource) -}}
{{- $keySource := include "ferrum-gateway.tlsSourceConfigured" (dict "root" .root "name" .keySource) -}}
{{- if or $pathPair (and $certSource $keySource) -}}true{{- end -}}
{{- end -}}

{{/* Host the computed exec probes must dial. The admin listener binds ONLY the
     configured FERRUM_ADMIN_BIND_ADDRESS, so a probe dialing 127.0.0.1 cannot
     reach a listener bound to a concrete non-loopback address (a pod/host IP, or
     even 127.0.0.2) — the kubelet then restart-loops the pod. Target the exact
     configured bind whenever it is concrete, and fall back to loopback ONLY for
     the wildcard forms:
       - IPv4 wildcard 0.0.0.0 (and the empty default, which binds loopback) → 127.0.0.1
       - IPv6 wildcard :: / [::] → ::1 (a [::]-bound listener is not guaranteed to
         accept v4-mapped 127.0.0.1: acceptance depends on IPV6_V6ONLY / dual-stack,
         which the runtime does not force; ::1 always reaches :: or ::1)
       - any concrete literal (127.0.0.1, 127.0.0.2, 10.0.0.5, ::1, fd00::1, ...) →
         itself; `ferrum-edge health --host` brackets bare IPv6 literals for us. */}}
{{- define "ferrum-gateway.probeHost" -}}
{{- $bind := (.Values.admin | default dict).bindAddress | default "" -}}
{{- $bind = trimSuffix "]" (trimPrefix "[" $bind) -}}
{{- if or (eq $bind "") (eq $bind "0.0.0.0") -}}127.0.0.1
{{- else if eq $bind "::" -}}::1
{{- else -}}{{ $bind }}
{{- end -}}
{{- end -}}

{{/* Source address the admin listener observes for the computed exec probe.
     Linux selects 127.0.0.1 when connecting to any concrete 127/8 destination;
     other concrete/wildcard probe hosts use the same local address they dial.
     IPv4-mapped IPv6 destinations are canonicalized to IPv4 first (matching the
     runtime), so `::ffff:127.0.0.2` is a 127/8 dial and the observed source is
     `127.0.0.1`, not the mapped destination text. Ordinary IPv6 is unchanged.
     Input is the root context: the probe host comes from the chart-wide
     `.Values.admin` through `ferrum-gateway.probeHost`, unlike the mesh copy,
     which takes an already-resolved per-component host. */}}
{{- define "ferrum-gateway.probeSource" -}}
{{- $host := include "ferrum-gateway.probeHost" . -}}
{{- $v4 := include "ferrum-gateway.ipv4ToInt" $host -}}
{{- if eq $v4 "" -}}{{- $v4 = include "ferrum-gateway.ipv4MappedToInt" $host -}}{{- end -}}
{{- if ne $v4 "" -}}
{{- $int := $v4 | int64 -}}
{{- if eq (div $int 16777216 | int) 127 -}}127.0.0.1
{{- else -}}{{ include "ferrum-gateway.ipv4IntToDotted" $int }}
{{- end -}}
{{- else -}}{{ $host }}
{{- end -}}
{{- end -}}

{{/* "true" when the value parses as a strict IPv4 or IPv6 literal, else "".
     Mirrors the runtime's IpAddr parsing: IPv4 octets are canonical decimal and
     IPv6 is fully expanded/validated, including an optional embedded IPv4 tail. */}}
{{- define "ferrum-gateway.isIpLiteral" -}}
{{- $v := . | toString -}}
{{- $octet := "(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])" -}}
{{- $ipv4 := printf "^%s\\.%s\\.%s\\.%s$" $octet $octet $octet $octet -}}
{{- if regexMatch $ipv4 $v -}}true
{{- else if and (contains ":" $v) (include "ferrum-gateway.ipv6Hextets" $v) -}}true
{{- end -}}
{{- end -}}

{{/* "true" when a bind address is loopback: empty (the runtime's loopback
     default), any 127/8 IPv4 literal, or any spelling of IPv6 ::1
     (0:0:0:0:0:0:0:1, [::1], ...). The address is parsed, not prefix-matched,
     so an expanded IPv6 loopback is not mistaken for a routable bind. Same rule
     as ferrum-mesh.isLoopbackBind. */}}
{{- define "ferrum-gateway.isLoopbackBind" -}}
{{- $bind := . | toString | trim | trimPrefix "[" | trimSuffix "]" -}}
{{- $v4 := include "ferrum-gateway.ipv4ToInt" $bind -}}
{{- if eq $bind "" -}}
true
{{- else if ne $v4 "" -}}
{{- if eq (div ($v4 | int64) 16777216 | int) 127 -}}true{{- end -}}
{{- else if eq (include "ferrum-gateway.ipv6Hextets" $bind) "0,0,0,0,0,0,0,1" -}}
true
{{- end -}}
{{- end -}}

{{/* Convert a validated IPv4 literal to its unsigned 32-bit integer value. */}}
{{- define "ferrum-gateway.ipv4ToInt" -}}
{{- $v := . | toString -}}
{{- if and (include "ferrum-gateway.isIpLiteral" $v) (not (contains ":" $v)) -}}
{{- $parts := splitList "." $v -}}
{{- add (mul (index $parts 0 | int64) 16777216) (mul (index $parts 1 | int64) 65536) (mul (index $parts 2 | int64) 256) (index $parts 3 | int64) -}}
{{- end -}}
{{- end -}}

{{/* Convert an unsigned 32-bit IPv4 integer back to dotted-decimal. */}}
{{- define "ferrum-gateway.ipv4IntToDotted" -}}
{{- $v := . | int64 -}}
{{- printf "%d.%d.%d.%d" (div $v 16777216) (mod (div $v 65536) 256) (mod (div $v 256) 256) (mod $v 256) -}}
{{- end -}}

{{/* Convert one validated IPv6 hextet to an integer. Helm has no base-16 atoi. */}}
{{- define "ferrum-gateway.hexToInt" -}}
{{- $digits := dict "0" 0 "1" 1 "2" 2 "3" 3 "4" 4 "5" 5 "6" 6 "7" 7 "8" 8 "9" 9 "a" 10 "b" 11 "c" 12 "d" 13 "e" 14 "f" 15 -}}
{{- $value := 0 -}}
{{- range $digit := regexFindAll "." (lower (. | toString)) -1 -}}
{{- $value = add (mul $value 16) (get $digits $digit) -}}
{{- end -}}
{{- $value -}}
{{- end -}}

{{/* Expand an IPv6 literal to eight decimal hextets. Embedded IPv4 tails are
     converted to two hextets before expanding `::`. */}}
{{- define "ferrum-gateway.ipv6Hextets" -}}
{{- $ip := lower (. | toString) -}}
{{- $valid := and (contains ":" $ip) (regexMatch "^[0-9a-f:.]+$" $ip) (not (regexMatch "[0-9a-f]{5,}" $ip)) -}}
{{- if and $valid (contains "." $ip) -}}
{{- $tail := regexFind "[0-9.]+$" $ip -}}
{{- $tailInt := include "ferrum-gateway.ipv4ToInt" $tail -}}
{{- if not $tailInt -}}
{{- $valid = false -}}
{{- else -}}
{{- $tailValue := $tailInt | int64 -}}
{{- $ip = regexReplaceAll "[0-9.]+$" $ip (printf "%x:%x" (div $tailValue 65536) (mod $tailValue 65536)) -}}
{{- end -}}
{{- end -}}
{{- $hextets := list -}}
{{- if $valid -}}
{{- $sides := splitList "::" $ip -}}
{{- if gt (len $sides) 2 -}}
{{- $valid = false -}}
{{- else if eq (len $sides) 2 -}}
{{- $left := list -}}
{{- $right := list -}}
{{- if index $sides 0 -}}{{- $left = splitList ":" (index $sides 0) -}}{{- end -}}
{{- if index $sides 1 -}}{{- $right = splitList ":" (index $sides 1) -}}{{- end -}}
{{- $missing := sub 8 (add (len $left) (len $right)) | int -}}
{{- if lt $missing 1 -}}
{{- $valid = false -}}
{{- else -}}
{{- range $part := $left -}}{{- $hextets = append $hextets $part -}}{{- end -}}
{{- range until $missing -}}{{- $hextets = append $hextets "0" -}}{{- end -}}
{{- range $part := $right -}}{{- $hextets = append $hextets $part -}}{{- end -}}
{{- end -}}
{{- else -}}
{{- $hextets = splitList ":" $ip -}}
{{- if ne (len $hextets) 8 -}}{{- $valid = false -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- $decimal := list -}}
{{- if $valid -}}
{{- range $part := $hextets -}}
{{- if not (regexMatch "^[0-9a-f]{1,4}$" $part) -}}
{{- $valid = false -}}
{{- else -}}
{{- $decimal = append $decimal (include "ferrum-gateway.hexToInt" $part) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and $valid (eq (len $decimal) 8) -}}{{- join "," $decimal -}}{{- end -}}
{{- end -}}

{{/* Return the embedded IPv4 integer for an IPv4-mapped IPv6 literal. */}}
{{- define "ferrum-gateway.ipv4MappedToInt" -}}
{{- $hextets := include "ferrum-gateway.ipv6Hextets" (. | toString) -}}
{{- if $hextets -}}
{{- $h := splitList "," $hextets -}}
{{- if and (eq (index $h 0 | int) 0) (eq (index $h 1 | int) 0) (eq (index $h 2 | int) 0) (eq (index $h 3 | int) 0) (eq (index $h 4 | int) 0) (eq (index $h 5 | int) 65535) -}}
{{- add (mul (index $h 6 | int64) 65536) (index $h 7 | int64) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Strictly validate one admin allowlist entry using the same accepted shapes
     as CidrSet::parse_strict: a bare IPv4/IPv6 literal or one literal plus a
     decimal prefix in the family range. IPv4-mapped IPv6 CIDRs require a prefix
     of at least 96 because the runtime canonicalizes them to IPv4. */}}
{{- define "ferrum-gateway.validAdminCidrEntry" -}}
{{- $entry := trim (. | toString) -}}
{{- $parts := splitList "/" $entry -}}
{{- $valid := false -}}
{{- if and $entry (or (eq (len $parts) 1) (eq (len $parts) 2)) -}}
{{- $network := trim (index $parts 0) -}}
{{- $ipValid := false -}}
{{- $isV6 := contains ":" $network -}}
{{- $mappedV6 := false -}}
{{- if $isV6 -}}
{{- $hextets := include "ferrum-gateway.ipv6Hextets" $network -}}
{{- if $hextets -}}
{{- $ipValid = true -}}
{{- $h := splitList "," $hextets -}}
{{- $mappedV6 = and (eq (index $h 0 | int) 0) (eq (index $h 1 | int) 0) (eq (index $h 2 | int) 0) (eq (index $h 3 | int) 0) (eq (index $h 4 | int) 0) (eq (index $h 5 | int) 65535) -}}
{{- end -}}
{{- else -}}
{{- $ipv4 := include "ferrum-gateway.ipv4ToInt" $network -}}
{{- if ne $ipv4 "" -}}{{- $ipValid = true -}}{{- end -}}
{{- end -}}
{{- if $ipValid -}}
{{- if eq (len $parts) 1 -}}
{{- $valid = true -}}
{{- else -}}
{{- $prefixText := trim (index $parts 1) -}}
{{- if regexMatch "^\\+?[0-9]+$" $prefixText -}}
{{- $unsignedPrefix := trimPrefix "+" $prefixText -}}
{{- $normalizedPrefix := regexReplaceAll "^0+" $unsignedPrefix "" -}}
{{- if eq $normalizedPrefix "" -}}{{- $normalizedPrefix = "0" -}}{{- end -}}
{{- if le (len $normalizedPrefix) 3 -}}
{{- $prefix := atoi $normalizedPrefix -}}
{{- if and (not $isV6) (le $prefix 32) -}}{{- $valid = true -}}{{- end -}}
{{- if and $isV6 (le $prefix 128) (or (not $mappedV6) (ge $prefix 96)) -}}{{- $valid = true -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $valid -}}true{{- end -}}
{{- end -}}

{{/* "true" when validated CIDRs jointly cover every address in either family.
     Each CIDR becomes a binary prefix; sibling prefixes collapse recursively to
     their parent, mirroring CidrSet::permits_all_family for /0s and unions. */}}
{{- define "ferrum-gateway.adminAllowlistPermitsAll" -}}
{{- $coverage := dict -}}
{{- range $raw := splitList "," (. | toString) -}}
{{- $parts := splitList "/" (trim $raw) -}}
{{- $network := trim (index $parts 0) -}}
{{- $networkV4 := include "ferrum-gateway.ipv4ToInt" $network -}}
{{- $mappedV4 := include "ferrum-gateway.ipv4MappedToInt" $network -}}
{{- if and (eq $networkV4 "") (ne $mappedV4 "") -}}{{- $networkV4 = $mappedV4 -}}{{- end -}}
{{- if ne $networkV4 "" -}}
{{- $prefix := 32 -}}
{{- if eq (len $parts) 2 -}}
{{- $prefix = atoi (trim (index $parts 1)) -}}
{{- /* Mapped CIDRs are stored as IPv4 after subtracting the 96-bit prefix.
     Bare mapped addresses have no prefix to subtract: they are already a
     single IPv4 host (/32). Subtracting 96 from that default 32 produced a
     negative length and could collapse the family to "permits all". */ -}}
{{- if ne $mappedV4 "" -}}{{- $prefix = sub $prefix 96 | int -}}{{- end -}}
{{- end -}}
{{- $bits := include "ferrum-gateway.ipv4Bits" $networkV4 -}}
{{- $_ := set $coverage (printf "4:%s" (substr 0 $prefix $bits)) true -}}
{{- else -}}
{{- $bits := include "ferrum-gateway.ipv6Bits" $network -}}
{{- if $bits -}}
{{- $prefix := 128 -}}
{{- if eq (len $parts) 2 -}}{{- $prefix = atoi (trim (index $parts 1)) -}}{{- end -}}
{{- $_ := set $coverage (printf "6:%s" (substr 0 $prefix $bits)) true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{/* Collapse from leaves toward each family root. Re-reading keys at every
     depth lets a parent created at depth N participate at depth N-1. */}}
{{- range $depth := untilStep 128 0 -1 -}}
{{- range $key := keys $coverage -}}
{{- $keyParts := splitList ":" $key -}}
{{- $family := index $keyParts 0 -}}
{{- $bits := index $keyParts 1 -}}
{{- if eq (len $bits) $depth -}}
{{- $parentBits := substr 0 (sub $depth 1 | int) $bits -}}
{{- $lastBit := substr (sub $depth 1 | int) $depth $bits -}}
{{- $siblingBit := ternary "0" "1" (eq $lastBit "1") -}}
{{- $sibling := printf "%s:%s%s" $family $parentBits $siblingBit -}}
{{- if hasKey $coverage $sibling -}}
{{- $_ := set $coverage (printf "%s:%s" $family $parentBits) true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if or (hasKey $coverage "4:") (hasKey $coverage "6:") -}}true{{- end -}}
{{- end -}}

{{/* Return "true" when one comma-separated allowlist entry contains the supplied
     probe source. This mirrors IpNet::contains for both IP families so ordinary
     covering subnets (127.0.0.0/8, 10.0.0.0/8, fd00::/8, ...) are accepted. */}}
{{- define "ferrum-gateway.adminAllowlistContainsIp" -}}
{{- $target := .ip | toString | trimPrefix "[" | trimSuffix "]" | lower -}}
{{- $targetV4 := include "ferrum-gateway.ipv4ToInt" $target -}}
{{- if eq $targetV4 "" -}}{{- $targetV4 = include "ferrum-gateway.ipv4MappedToInt" $target -}}{{- end -}}
{{- $targetV6 := include "ferrum-gateway.ipv6Hextets" $target -}}
{{- $found := false -}}
{{- range $raw := splitList "," (.allowedCidrs | default "") -}}
{{- $entry := trim $raw | lower -}}
{{- $parts := splitList "/" $entry -}}
{{- $network := trim (index $parts 0) -}}
{{- $networkV4 := include "ferrum-gateway.ipv4ToInt" $network -}}
{{- $networkMappedV4 := include "ferrum-gateway.ipv4MappedToInt" $network -}}
{{- if and (eq $networkV4 "") $networkMappedV4 -}}{{- $networkV4 = $networkMappedV4 -}}{{- end -}}
{{- $networkV6 := include "ferrum-gateway.ipv6Hextets" $network -}}
{{- if eq (len $parts) 1 -}}
{{- if and (ne $targetV4 "") (ne $networkV4 "") (eq ($targetV4 | int64) ($networkV4 | int64)) -}}
{{- $found = true -}}
{{- else if and $targetV6 $networkV6 (eq $targetV6 $networkV6) -}}
{{- $found = true -}}
{{- end -}}
{{- else if and (eq (len $parts) 2) (regexMatch "^\\+?[0-9]+$" (trim (index $parts 1))) -}}
{{- $prefix := atoi (trim (index $parts 1)) -}}
{{- $v4Prefix := $prefix -}}
{{- if $networkMappedV4 -}}{{- $v4Prefix = sub $prefix 96 | int -}}{{- end -}}
{{- if and (ne $targetV4 "") (ne $networkV4 "") (ge $v4Prefix 0) (le $v4Prefix 32) -}}
{{- $blockSize := 1 | int64 -}}
{{- range until (sub 32 $v4Prefix | int) -}}{{- $blockSize = mul $blockSize 2 -}}{{- end -}}
{{- if eq (div ($targetV4 | int64) $blockSize) (div ($networkV4 | int64) $blockSize) -}}{{- $found = true -}}{{- end -}}
{{- end -}}
{{/* A mapped IPv6 query still matches ordinary IPv6 rules at runtime. Mapped
     networks are excluded here because the runtime folds those into IPv4. */}}
{{- if and (not $networkMappedV4) $targetV6 $networkV6 (ge $prefix 0) (le $prefix 128) -}}
{{- $targetParts := splitList "," $targetV6 -}}
{{- $networkParts := splitList "," $networkV6 -}}
{{- $matches := true -}}
{{- $fullHextets := div $prefix 16 | int -}}
{{- range $i := until $fullHextets -}}
{{- if ne (index $targetParts $i | int) (index $networkParts $i | int) -}}{{- $matches = false -}}{{- end -}}
{{- end -}}
{{- $remainingBits := mod $prefix 16 | int -}}
{{- if and $matches (gt $remainingBits 0) -}}
{{- $blockSize := 1 -}}
{{- range until (sub 16 $remainingBits | int) -}}{{- $blockSize = mul $blockSize 2 -}}{{- end -}}
{{- if ne (div (index $targetParts $fullHextets | int) $blockSize) (div (index $networkParts $fullHextets | int) $blockSize) -}}{{- $matches = false -}}{{- end -}}
{{- end -}}
{{- if $matches -}}{{- $found = true -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $found -}}true{{- end -}}
{{- end -}}

{{/*
Return the first DP CP URL that is PLAINTEXT to a non-loopback host, or "" if
none. Mirrors cp_dp_grpc_url_is_nonloopback_plaintext() in
src/config/env_config.rs: http:// or grpc:// scheme to a host that is not
127.0.0.0/8, ::1, or (a subdomain of) localhost. The binary remains
authoritative for hosts this best-effort regex does not classify.
*/}}
{{- define "ferrum-gateway.dpPlaintextUrl" -}}
{{- $bad := "" -}}
{{- range $u := splitList "," (.Values.dp.cpGrpcUrls | default "") -}}
{{- $url := trim $u -}}
{{- if and $url (regexMatch "(?i)^(http|grpc)://" $url) -}}
{{- if not (regexMatch "(?i)^(http|grpc)://(127\\.[0-9]+\\.[0-9]+\\.[0-9]+|localhost|[^/@:]*\\.localhost|\\[::1\\])(:[0-9]+)?(/|$)" $url) -}}
{{- if not $bad -}}{{- $bad = $url -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $bad -}}
{{- end -}}

{{/* First DP CP URL whose scheme is not one the binary accepts, or "". The DP
     runtime parses every FERRUM_DP_CP_GRPC_URLS entry and rejects any scheme
     other than http/https/grpc/grpcs at startup, so surface typos (htt://,
     schemeless host:port) and uppercase variants at render time. */}}
{{- define "ferrum-gateway.dpInvalidSchemeUrl" -}}
{{- $bad := "" -}}
{{- range $u := splitList "," (.Values.dp.cpGrpcUrls | default "") -}}
{{- $url := trim $u -}}
{{- if $url -}}
{{- $scheme := lower (regexFind "^[a-zA-Z0-9+.-]*" $url) -}}
{{- if not (has $scheme (list "http" "https" "grpc" "grpcs")) -}}
{{- if not $bad -}}{{- $bad = $url -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $bad -}}
{{- end -}}

{{/* First DP CP URL that carries a scheme but no host (e.g. "https://",
     "grpc://:50051"), or "". The DP runtime parses every FERRUM_DP_CP_GRPC_URLS
     entry with url::Url and rejects a URL whose host is empty, so a scheme-only
     value renders cleanly yet fails at boot. Strip the scheme and any userinfo,
     then require a non-empty host before the port/path/query/fragment. */}}
{{- define "ferrum-gateway.dpHostlessUrl" -}}
{{- $bad := "" -}}
{{- range $u := splitList "," (.Values.dp.cpGrpcUrls | default "") -}}
{{- $url := trim $u -}}
{{- if and $url (regexMatch "(?i)^[a-z0-9+.-]+://" $url) -}}
{{- $rest := regexReplaceAll "(?i)^[a-z0-9+.-]+://" $url "" -}}
{{- $rest = regexReplaceAll "^[^/?#@]*@" $rest "" -}}
{{- $host := regexFind "^[^:/?#]*" $rest -}}
{{- if not $host -}}
{{- if not $bad -}}{{- $bad = $url -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $bad -}}
{{- end -}}

{{/* True when a secret source (value / existingSecret.name / valueFrom) is set. */}}
{{- define "ferrum-gateway.sourceConfigured" -}}
{{- $source := . | default dict -}}
{{- $existing := $source.existingSecret | default dict -}}
{{- if or $source.value $source.valueFrom $existing.name -}}true{{- end -}}
{{- end -}}

{{/* Count secretFileMounts entries that resolve one required base env var. */}}
{{- define "ferrum-gateway.secretFileSourceCount" -}}
{{- $count := 0 -}}
{{- range .root.Values.secretFileMounts -}}
{{- if eq (.name | default "") $.envName -}}
{{- $count = add $count 1 -}}
{{- end -}}
{{- end -}}
{{- $count -}}
{{- end -}}

{{/*
Validate a secret source: at most one of value, existingSecret.name, valueFrom,
or the matching secretFileMounts/_FILE source, and (optionally) a minimum
inline-value length. When .optional is truthy the credential may be omitted
entirely (count 0 is allowed) but supplying more than one source is still a
render-time conflict — the binary rejects multiple sources for one base key even
where the credential itself is optional (e.g. the file-mode admin JWT). When
.optional is falsy exactly one source is required.
*/}}
{{- define "ferrum-gateway.validateOneSource" -}}
{{- $label := .label -}}
{{- $source := .source | default dict -}}
{{- $existing := $source.existingSecret | default dict -}}
{{- $count := 0 -}}
{{- if $source.value -}}{{- $count = add $count 1 -}}{{- end -}}
{{- if $source.valueFrom -}}{{- $count = add $count 1 -}}{{- end -}}
{{- if $existing.name -}}{{- $count = add $count 1 -}}{{- end -}}
{{- $fileCount := include "ferrum-gateway.secretFileSourceCount" (dict "root" .root "envName" .envName) | int -}}
{{- $count = add $count $fileCount -}}
{{- if .optional -}}
{{- if gt $count 1 -}}
{{- fail (printf "%s accepts at most one source, but %d are configured; the binary rejects multiple sources for one base key. Set only one of value, existingSecret.name, valueFrom, or a secretFileMounts entry name=%s (it is optional in this mode)." $label $count .envName) -}}
{{- end -}}
{{- else -}}
{{- if ne $count 1 -}}
{{- fail (printf "%s requires exactly one of value, existingSecret.name, valueFrom, or secretFileMounts entry name=%s" $label .envName) -}}
{{- end -}}
{{- end -}}
{{- if and $source.value .minLength (lt (len $source.value) (.minLength | int)) -}}
{{- fail (printf "%s.value must be at least %d characters" $label (.minLength | int)) -}}
{{- end -}}
{{- end -}}

{{/* Render an env var from a secret source (value or Secret reference). */}}
{{- define "ferrum-gateway.renderSecretEnv" -}}
{{- $source := .source | default dict -}}
{{- $existing := $source.existingSecret | default dict -}}
- name: {{ .name }}
{{- if $source.valueFrom }}
  valueFrom:
{{ toYaml $source.valueFrom | nindent 4 }}
{{- else if $existing.name }}
  valueFrom:
    secretKeyRef:
      name: {{ $existing.name | quote }}
      key: {{ default .defaultKey $existing.key | quote }}
{{- else }}
  value: {{ $source.value | quote }}
{{- end }}
{{- end -}}

{{- define "ferrum-gateway.uriComponentEncode" -}}
{{- . | toString | urlquery | replace "+" "%20" -}}
{{- end -}}

{{- define "ferrum-gateway.structuredDbUrl" -}}
{{- $db := . -}}
{{- $port := "" -}}
{{- if $db.port -}}{{- $port = printf ":%v" $db.port -}}{{- end -}}
{{- $host := $db.host -}}
{{- if and (contains ":" $host) (not (hasPrefix "[" $host)) -}}
{{- $host = printf "[%s]" $host -}}
{{- end -}}
{{- $auth := "" -}}
{{- if and $db.username $db.password -}}
{{- $auth = printf "%s:%s@" (include "ferrum-gateway.uriComponentEncode" $db.username) (include "ferrum-gateway.uriComponentEncode" $db.password) -}}
{{- end -}}
{{- $path := "" -}}
{{- if $db.name -}}{{- $path = printf "/%s" (include "ferrum-gateway.uriComponentEncode" $db.name) -}}{{- end -}}
{{- $query := "" -}}
{{- if $db.params -}}
{{- $pairs := list -}}
{{- range $key := keys $db.params | sortAlpha -}}
{{- $pairs = append $pairs (printf "%s=%s" (include "ferrum-gateway.uriComponentEncode" $key) (include "ferrum-gateway.uriComponentEncode" (get $db.params $key))) -}}
{{- end -}}
{{- if $pairs -}}{{- $query = printf "?%s" (join "&" $pairs) -}}{{- end -}}
{{- end -}}
{{- printf "%s://%s%s%s%s%s" $db.type $auth $host $port $path $query -}}
{{- end -}}

{{- define "ferrum-gateway.renderDbUrlEnv" -}}
{{- $db := .Values.database | default dict -}}
{{- $existing := $db.existingSecret | default dict -}}
{{- $sqlite := $db.sqlite | default dict -}}
- name: FERRUM_DB_URL
{{- if $db.urlFrom }}
  valueFrom:
{{ toYaml $db.urlFrom | nindent 4 }}
{{- else if $existing.name }}
  valueFrom:
    secretKeyRef:
      name: {{ $existing.name | quote }}
      key: {{ default "url" $existing.urlKey | quote }}
{{- else if $db.url }}
  value: {{ $db.url | quote }}
{{- else if and (eq $db.type "sqlite") $sqlite.path }}
  value: {{ printf "sqlite:%s?mode=%s" $sqlite.path (default "rwc" $sqlite.mode) | quote }}
{{- else }}
  value: {{ include "ferrum-gateway.structuredDbUrl" $db | quote }}
{{- end }}
{{- end -}}

{{/* ---------------------------------------------------------------------------
Validation: fail render on missing/unsafe configuration.
--------------------------------------------------------------------------- */}}
{{- define "ferrum-gateway.validateDatabase" -}}
{{- $db := .Values.database | default dict -}}
{{- if not $db.type -}}
{{- fail (printf "database.type is required for mode=%s (one of: sqlite, postgres, mysql, mongodb)" .Values.mode) -}}
{{- end -}}
{{- if not (has $db.type (list "sqlite" "postgres" "mysql" "mongodb")) -}}
{{- fail "database.type must be one of: sqlite, postgres, mysql, mongodb" -}}
{{- end -}}
{{- $urlCount := 0 -}}
{{- $existing := $db.existingSecret | default dict -}}
{{- $sqlite := $db.sqlite | default dict -}}
{{- $dbUrlFileCount := include "ferrum-gateway.secretFileSourceCount" (dict "root" . "envName" "FERRUM_DB_URL") | int -}}
{{- if $db.url -}}{{- $urlCount = add $urlCount 1 -}}{{- end -}}
{{- if $db.urlFrom -}}{{- $urlCount = add $urlCount 1 -}}{{- end -}}
{{- if $existing.name -}}{{- $urlCount = add $urlCount 1 -}}{{- end -}}
{{- if and (eq $db.type "sqlite") $sqlite.path -}}{{- $urlCount = add $urlCount 1 -}}{{- end -}}
{{- if $db.host -}}{{- $urlCount = add $urlCount 1 -}}{{- end -}}
{{- $urlCount = add $urlCount $dbUrlFileCount -}}
{{- if ne $urlCount 1 -}}
{{- fail "database requires exactly one URL source: url, urlFrom, existingSecret.name, sqlite.path, structured host settings, or secretFileMounts entry name=FERRUM_DB_URL" -}}
{{- end -}}
{{- if and (ne $db.type "sqlite") $sqlite.path -}}
{{- fail "database.sqlite.path is valid only when database.type=sqlite" -}}
{{- end -}}
{{- if and (eq $db.type "sqlite") $db.host -}}
{{- fail "database.host is not valid when database.type=sqlite" -}}
{{- end -}}
{{- if and $db.host (or (eq $db.type "postgres") (eq $db.type "mysql")) (not $db.name) -}}
{{- fail "database.name is required for structured postgres/mysql database URLs" -}}
{{- end -}}
{{- if or $db.username $db.password -}}
{{- if not $db.host -}}{{- fail "database username/password require structured host settings" -}}{{- end -}}
{{- if not (and $db.username $db.password) -}}{{- fail "database structured credentials require both username and password, or neither" -}}{{- end -}}
{{- end -}}
{{- end -}}

{{/* Namespace of one gatewayApi.secretReaderRbac.secrets entry: its own
     namespace, else ferrumNamespace, the Ferrum namespace this data plane
     serves (the Gateway namespace whose listener Secrets it reads). Empty
     when both are: the chart cannot see a FERRUM_NAMESPACE that a ferrum.conf
     sets, so it never guesses the binary's `ferrum` default, and validation
     refuses the entry instead. */}}
{{- define "ferrum-gateway.gatewayApiSecretNamespace" -}}
{{- $grant := .grant | default dict -}}
{{- $grant.namespace | default .root.Values.ferrumNamespace -}}
{{- end -}}

{{/* Issue #8061: gatewayApi.secretReaderRbac grants Secret `get` to this
     release's ServiceAccount. Only a data plane reads Gateway listener
     Secrets, the grant must name at least one namespace, each namespace at
     most once (one Role per namespace keeps resourceNames in one place), and
     each entry must name its Secrets or say allowAllSecrets=true: an RBAC rule
     without resourceNames covers every Secret in the namespace, which must
     never be what a forgotten list means (issue #8095). The namespace must be
     a valid Kubernetes name, which ferrumNamespace does not have to be. The
     subject must be a ServiceAccount this release owns: granting the
     namespace's shared `default` ServiceAccount would hand every pod that
     runs as it the same Secrets. */}}
{{- define "ferrum-gateway.validateGatewayApiSecretReader" -}}
{{- $rbac := (.Values.gatewayApi | default dict).secretReaderRbac | default dict -}}
{{- if $rbac.enabled -}}
{{- if ne .Values.mode "dp" -}}
{{- fail (printf "gatewayApi.secretReaderRbac.enabled=true requires mode=dp (got %q): only a data plane reads Gateway API listener certificate Secrets." .Values.mode) -}}
{{- end -}}
{{- $secrets := $rbac.secrets | default list -}}
{{- if eq (len $secrets) 0 -}}
{{- fail "gatewayApi.secretReaderRbac.enabled=true needs at least one gatewayApi.secretReaderRbac.secrets entry (namespace \"\" is ferrumNamespace, the namespace this data plane serves)." -}}
{{- end -}}
{{- $seen := dict -}}
{{- range $grant := $secrets -}}
{{- $namespace := include "ferrum-gateway.gatewayApiSecretNamespace" (dict "root" $ "grant" $grant) -}}
{{- if eq $namespace "" -}}
{{- fail "gatewayApi.secretReaderRbac.secrets has an entry without a namespace while ferrumNamespace is unset. Name the Secret namespace in the entry, or set ferrumNamespace: the chart cannot see a FERRUM_NAMESPACE set through a ferrum.conf, so it does not guess one." -}}
{{- end -}}
{{- if not (and (le (len $namespace) 63) (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $namespace)) -}}
{{- fail (printf "gatewayApi.secretReaderRbac.secrets resolves to namespace %q, which is not a Kubernetes namespace name (at most 63 lowercase letters, digits and hyphens, starting and ending with a letter or digit). An entry without a namespace uses ferrumNamespace; name the Secrets' Kubernetes namespace in the entry instead." $namespace) -}}
{{- end -}}
{{- if hasKey $seen $namespace -}}
{{- fail (printf "gatewayApi.secretReaderRbac.secrets names namespace %q more than once; list every Secret of a namespace in one entry's resourceNames." $namespace) -}}
{{- end -}}
{{- $_ := set $seen $namespace true -}}
{{- if and $grant.resourceNames $grant.allowAllSecrets -}}
{{- fail (printf "gatewayApi.secretReaderRbac.secrets sets both resourceNames and allowAllSecrets=true for namespace %q. Keep resourceNames to grant only those Secrets, or remove them to grant every Secret in the namespace." $namespace) -}}
{{- end -}}
{{- if not (or $grant.resourceNames $grant.allowAllSecrets) -}}
{{- fail (printf "gatewayApi.secretReaderRbac.secrets has no resourceNames for namespace %q. List the Gateway listener certificate Secrets to grant in resourceNames, or set allowAllSecrets=true on the entry to grant get on every Secret in that namespace." $namespace) -}}
{{- end -}}
{{- end -}}
{{- if eq (include "ferrum-gateway.serviceAccountName" . | trim) "default" -}}
{{- fail "gatewayApi.secretReaderRbac.enabled=true would grant Secret get to the namespace's shared \"default\" ServiceAccount, and so to every pod that runs as it. Set serviceAccount.create=true (the default) or name a dedicated ServiceAccount in serviceAccount.name." -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.validate" -}}
{{- $mode := .Values.mode | default "" -}}
{{- if eq $mode "migrate" -}}
{{- fail "mode=migrate is not deployed by the ferrum-gateway or ferrum-mesh charts. Run explicit migrate as an external pre-deploy Kubernetes Job (see charts/ferrum-gateway/examples/migrate-job-*.yaml and docs/kubernetes_deployment.md#explicit-migrate-mode-external-job). database/cp installs still auto-apply pending core schema migrations on startup." -}}
{{- else if not (has $mode (list "database" "file" "cp" "dp")) -}}
{{- fail (printf "mode must be one of: database, file, cp, dp (got %q). The mesh, injector, and node_agent modes live in the ferrum-mesh chart, not this one. Explicit migrate mode is an external Job workflow, not a chart mode." $mode) -}}
{{- end -}}
{{/* Issue #4384: the binary defaults the in-cluster CRD controller on, but this
     chart never renders ClusterRole grants. enabled=true would reproduce the
     unbounded 403 watch loops behind a flag. ferrum-mesh is the designated
     controller (controlPlane.rbac). */}}
{{- if (.Values.k8sController | default dict).enabled -}}
{{- fail "k8sController.enabled=true is not supported on the ferrum-gateway chart: this chart does not render the ClusterRole the in-cluster Kubernetes CRD controller needs (core namespace/service/secret/configmap/endpointslice watches 403-retry for the life of the process without it). Use the ferrum-mesh chart (charts/ferrum-mesh, controlPlane.rbac) instead. Leave k8sController.enabled=false (the default) so mode=cp renders FERRUM_K8S_CONTROLLER_ENABLED=false and FERRUM_K8S_POD_DISCOVERY_ENABLED=false." -}}
{{- end -}}
{{- include "ferrum-gateway.validateGatewayApiSecretReader" . -}}
{{/* Issue #7426: Kubernetes refuses an autoscaling/v2 HPA whose maxReplicas
     is below minReplicas, and allows minReplicas=0 only with an Object or
     External metric. hpa.yaml emits only Resource (cpu/memory) metrics, so an
     enabled HPA needs 1 <= minReplicas <= maxReplicas. A cleared minimum
     (minReplicas: null) is omitted from the HPA, and Kubernetes defaults it to
     1, so it is checked as 1 (not with `default`, which would also replace an
     explicit 0). */}}
{{- if .Values.autoscaling.enabled -}}
{{- $minReplicas := 1 -}}
{{- if not (kindIs "invalid" .Values.autoscaling.minReplicas) -}}
{{- $minReplicas = .Values.autoscaling.minReplicas | int -}}
{{- end -}}
{{- $maxReplicas := .Values.autoscaling.maxReplicas | int -}}
{{- if lt $minReplicas 1 -}}
{{- fail (printf "autoscaling.minReplicas=%d is invalid with autoscaling.enabled=true: the chart's HorizontalPodAutoscaler uses only Resource (cpu/memory) metrics, and Kubernetes allows scale-to-zero only with Object or External metrics. Set autoscaling.minReplicas to at least 1." $minReplicas) -}}
{{- end -}}
{{- if lt $maxReplicas $minReplicas -}}
{{- fail (printf "autoscaling.maxReplicas=%d is below autoscaling.minReplicas=%d; Kubernetes rejects a HorizontalPodAutoscaler whose maxReplicas is less than minReplicas. Set autoscaling.maxReplicas >= autoscaling.minReplicas." $maxReplicas $minReplicas) -}}
{{- end -}}
{{- end -}}
{{/* A generic secretFileMount emits <name>_FILE. Most chart-managed variables
     are also rendered directly, which gives the external-secret resolver two
     providers for the same base and aborts startup. Only the three first-class
     DB/JWT source guards suppress their direct env when a matching file source
     is selected. */}}
{{- $managedFileSources := list "FERRUM_DB_URL" "FERRUM_ADMIN_JWT_SECRET" "FERRUM_CP_DP_GRPC_JWT_SECRET" -}}
{{- $reservedEnv := splitList " " (include "ferrum-gateway.reservedEnv" .) -}}
{{- range $mount := .Values.secretFileMounts | default list -}}
{{- $name := $mount.name | default "" -}}
{{- if and (has $name $reservedEnv) (not (has $name $managedFileSources)) -}}
{{- fail (printf "secretFileMounts entry name=%s conflicts with a chart-managed env that is rendered directly; only FERRUM_DB_URL, FERRUM_ADMIN_JWT_SECRET, and FERRUM_CP_DP_GRPC_JWT_SECRET support replacing their first-class source with a matching _FILE mount" $name) -}}
{{- end -}}
{{- end -}}
{{- if or (eq $mode "database") (eq $mode "cp") -}}
{{- include "ferrum-gateway.validateDatabase" . -}}
{{- end -}}
{{- if or (eq $mode "database") (eq $mode "cp") -}}
{{- include "ferrum-gateway.validateOneSource" (dict "label" "admin.jwtSecret" "source" (.Values.admin.jwtSecret | default dict) "minLength" 32 "root" . "envName" "FERRUM_ADMIN_JWT_SECRET") -}}
{{- else if or (eq $mode "file") (eq $mode "dp") -}}
{{/* file and dp modes generate a random read-only admin JWT when none is
     supplied, so the credential is optional (a dp must never be handed the
     control plane's admin secret, which mints fleet-global admin tokens the CP
     accepts) — but if BOTH admin.jwtSecret.* and a
     secretFileMounts entry for FERRUM_ADMIN_JWT_SECRET are configured the chart
     would render both FERRUM_ADMIN_JWT_SECRET and _FILE, and startup rejects
     multiple sources for one base key. Enforce the same at-most-one conflict. */}}
{{- include "ferrum-gateway.validateOneSource" (dict "label" "admin.jwtSecret" "source" (.Values.admin.jwtSecret | default dict) "minLength" 32 "optional" true "root" . "envName" "FERRUM_ADMIN_JWT_SECRET") -}}
{{- end -}}
{{- $grpc := .Values.grpc | default dict -}}
{{- $tlsAll := .Values.tls | default dict -}}
{{- if eq $mode "cp" -}}
{{/* Advisory GHSA-3f2j-wwqw-grmg: the fleet-wide grpc.jwtSecret is handed to the
     very data planes it authorizes, so it cannot separate tenants. A CP serving
     more than one namespace (cp.namespaces naming a set, or "*") REFUSES TO
     START without cp.trustBundlePath (src/modes/control_plane.rs). Mirror that
     at render so the failure is a helm error, not a crash-looping pod. */}}
{{- $cpTrustBundle := (.Values.cp | default dict).trustBundlePath | default "" -}}
{{- $cpNsList := compact (splitList "," ((.Values.cp | default dict).namespaces | default "" | replace " " "")) -}}
{{- $cpMultiNamespace := or (has "*" $cpNsList) (gt (len $cpNsList) 1) -}}
{{- if and $cpMultiNamespace (not $cpTrustBundle) -}}
{{- fail (printf "cp.namespaces=%q makes this a multi-namespace control plane, which refuses to start with only grpc.jwtSecret: that value is distributed to the data planes it would authorize, so any tenant holding it can re-sign the JWT `ns` claim and subscribe to another tenant (advisory GHSA-3f2j-wwqw-grmg). Set cp.trustBundlePath to a mounted JSON bundle of namespace-bound verification credentials (see docs/cp_namespace_tenancy.md), or serve one namespace per CP." (.Values.cp.namespaces | default "")) -}}
{{- end -}}
{{/* With a trust bundle the verification credentials live in the bundle, so the
     shared secret is optional. Cross-cluster mesh remote discovery never uses it:
     each RemoteCluster mints its token from its own discovery_credential_ref. */}}
{{- if $cpTrustBundle -}}
{{- include "ferrum-gateway.validateOneSource" (dict "label" "grpc.jwtSecret" "source" ($grpc.jwtSecret | default dict) "minLength" 32 "root" . "envName" "FERRUM_CP_DP_GRPC_JWT_SECRET" "optional" true) -}}
{{- else -}}
{{- include "ferrum-gateway.validateOneSource" (dict "label" "grpc.jwtSecret" "source" ($grpc.jwtSecret | default dict) "minLength" 32 "root" . "envName" "FERRUM_CP_DP_GRPC_JWT_SECRET") -}}
{{- end -}}
{{/* The binary rejects a non-loopback PLAINTEXT CP gRPC bind (no TLS) unless
     FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true (src/config/env_config.rs). */}}
{{- $cpBind := .Values.cp.grpcBindAddress | default "0.0.0.0" -}}
{{/* The runtime parses FERRUM_CP_GRPC_LISTEN_ADDR with SocketAddr::parse
     (cp_grpc_socket_addr, src/config/env_config.rs), which requires an IP
     literal host and rejects hostnames like "localhost" — so a hostname bind
     renders cleanly and then exits at boot. Reject any non-IP host at render.
     Brackets on an IPv6 literal are stripped first (the listen-addr helper
     re-adds them). */}}
{{- $cpHasOpenBracket := hasPrefix "[" $cpBind -}}
{{- $cpHasCloseBracket := hasSuffix "]" $cpBind -}}
{{- if ne $cpHasOpenBracket $cpHasCloseBracket -}}
{{- fail (printf "cp.grpcBindAddress=%q has mismatched IPv6 brackets; use a bare IPv6 literal such as :: or a balanced bracketed literal such as [::]" $cpBind) -}}
{{- end -}}
{{- $cpBindHost := $cpBind | trimPrefix "[" | trimSuffix "]" -}}
{{- if and $cpHasOpenBracket (not (contains ":" $cpBindHost)) -}}
{{- fail (printf "cp.grpcBindAddress=%q brackets a non-IPv6 address; IPv4 bind addresses must use bare form such as 127.0.0.1 or 0.0.0.0" $cpBind) -}}
{{- end -}}
{{- if not (include "ferrum-gateway.isIpLiteral" $cpBindHost) -}}
{{- fail (printf "cp.grpcBindAddress=%q is not an IP literal: the runtime parses FERRUM_CP_GRPC_LISTEN_ADDR as an IP:port socket address and rejects hostnames (localhost, ferrum-cp, ...) at boot. Use an IP literal — 0.0.0.0 or :: to expose the CP gRPC listener, or 127.0.0.1/::1 for a loopback bind." $cpBind) -}}
{{- end -}}
{{- $cpGrpcPort := include "ferrum-gateway.cpGrpcPort" . -}}
{{- $cpLoopback := include "ferrum-gateway.isLoopbackBind" $cpBindHost -}}
{{- $cpGrpcTls := $tlsAll.cpGrpc | default dict -}}
{{- $cpGrpcTlsSet := include "ferrum-gateway.serverTlsConfigured" (dict "root" . "surface" $cpGrpcTls "certSource" "FERRUM_CP_GRPC_TLS_CERT_SOURCE" "keySource" "FERRUM_CP_GRPC_TLS_KEY_SOURCE") -}}
{{- if and (ne ($cpGrpcPort | toString) "0") (not $cpLoopback) (not $cpGrpcTlsSet) (not $grpc.allowPlaintext) -}}
{{- fail (printf "mode=cp hard-fails on a non-loopback PLAINTEXT gRPC bind (%s:%v). Set one of: gRPC TLS (tls.cpGrpc Secret or a complete FERRUM_CP_GRPC_TLS_{CERT,KEY}_SOURCE pair), a loopback cp.grpcBindAddress (127.0.0.1), or grpc.allowPlaintext=true to explicitly permit plaintext config sync (dev only; pair with networkPolicy.enabled=true)." $cpBind $cpGrpcPort) -}}
{{- end -}}
{{/* A ClusterIP Service routes to the pod IP + targetPort, never the container's
     loopback, so a loopback-bound CP gRPC listener published through the Service
     black-holes every DP connection even though Helm rendered cleanly. */}}
{{- $cpSvc := .Values.cp.service | default dict -}}
{{- if and $cpSvc.enabled $cpLoopback (ne ($cpGrpcPort | toString) "0") -}}
{{- fail (printf "cp.service.enabled=true is unreachable with a loopback cp.grpcBindAddress (%s): a Service routes to the pod IP, not the container loopback, so DPs cannot reach the CP gRPC listener. Bind a non-loopback address (0.0.0.0 or ::) with gRPC TLS or grpc.allowPlaintext, or set cp.service.enabled=false." $cpBind) -}}
{{- end -}}
{{- end -}}
{{- if eq $mode "dp" -}}
{{/* A stock DP always self-mints: the binary refuses FERRUM_DP_CP_GRPC_TOKEN_FILE
     in dp mode (its random per-process node_id can never match an external
     token's sub, issue #7273), so the shared secret is always required. */}}
{{- include "ferrum-gateway.validateOneSource" (dict "label" "grpc.jwtSecret" "source" ($grpc.jwtSecret | default dict) "minLength" 32 "root" . "envName" "FERRUM_CP_DP_GRPC_JWT_SECRET") -}}
{{- if not .Values.dp.cpGrpcUrls -}}
{{- fail "dp.cpGrpcUrls is required for mode=dp (comma-separated CP gRPC URLs, e.g. https://ferrum-cp:50051)" -}}
{{- end -}}
{{/* The DP runtime rejects any CP URL whose scheme is not http/https/grpc/grpcs
     (case-insensitive), so catch typos and schemeless host:port before boot. */}}
{{- $badScheme := include "ferrum-gateway.dpInvalidSchemeUrl" . -}}
{{- if $badScheme -}}
{{- fail (printf "dp.cpGrpcUrls entry %q has an unsupported scheme; each CP URL must start with https:// (TLS, recommended) or http:///grpc:// (plaintext, loopback or grpc.allowPlaintext only). The binary rejects other schemes at startup." $badScheme) -}}
{{- end -}}
{{/* The DP runtime rejects a CP URL with an empty host (e.g. "https://") even
     though it is not plaintext, so validate host presence for every scheme. */}}
{{- $hostless := include "ferrum-gateway.dpHostlessUrl" . -}}
{{- if $hostless -}}
{{- fail (printf "dp.cpGrpcUrls entry %q has no host; the DP runtime rejects a CP URL with an empty host at startup. Provide scheme://host[:port] (e.g. https://ferrum-cp:50051)." $hostless) -}}
{{- end -}}
{{/* The binary rejects a non-loopback PLAINTEXT (http://) CP URL unless
     FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT=true (src/config/env_config.rs). */}}
{{- if not $grpc.allowPlaintext -}}
{{- $badUrl := include "ferrum-gateway.dpPlaintextUrl" . -}}
{{- if $badUrl -}}
{{- fail (printf "dp.cpGrpcUrls entry %q is PLAINTEXT to a non-loopback host; the DP JWT and config data would cross the network in cleartext. Use an https:// URL (with tls.dpGrpc for CA pinning), target a loopback host, or set grpc.allowPlaintext=true to explicitly permit plaintext config sync (dev only)." $badUrl) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if eq $mode "dp" -}}
{{/* Bounded stale-config fence (issue #3726 / #4438). */}}
{{- $dpStale := .Values.dp | default dict -}}
{{- $staleAction := $dpStale.configStaleAction | default "" | toString -}}
{{- if and $staleAction (and (ne $staleAction "fail_closed") (ne $staleAction "readiness_only")) -}}
{{- fail (printf "dp.configStaleAction must be 'fail_closed' or 'readiness_only', got %q" $staleAction) -}}
{{- end -}}
{{- $maxStale := $dpStale.configMaxStaleSeconds | default "" -}}
{{- if and (ne ($maxStale | toString) "") (not (regexMatch "^[0-9]+$" ($maxStale | toString))) -}}
{{- fail (printf "dp.configMaxStaleSeconds must be a non-negative integer, got %q" ($maxStale | toString)) -}}
{{- end -}}
{{- end -}}
{{- if eq $mode "file" -}}
{{- $file := .Values.file | default dict -}}
{{- if and (not $file.inlineConfig) (not $file.existingConfigMap) -}}
{{- fail "mode=file requires either file.inlineConfig or file.existingConfigMap" -}}
{{- end -}}
{{- if and $file.inlineConfig $file.existingConfigMap -}}
{{- fail "set only one of file.inlineConfig or file.existingConfigMap, not both" -}}
{{- end -}}
{{- end -}}
{{/* Admin bind safety. The binary binds admin to loopback by default. */}}
{{- $admin := .Values.admin | default dict -}}
{{- $bind := $admin.bindAddress | default "" -}}
{{- $adminAllowedCidrs := $admin.allowedCidrs | default "" -}}
{{/* CidrSet::parse_strict rejects every malformed IP/CIDR and empty comma
     segment. Validate before treating the allowlist as a plaintext guard so a
     typo cannot render successfully and then CrashLoop during mode startup. */}}
{{- if trim $adminAllowedCidrs -}}
{{- range $raw := splitList "," $adminAllowedCidrs -}}
{{- $entry := trim $raw -}}
{{- if or (contains "[" $entry) (contains "]" $entry) -}}
{{- fail (printf "admin.allowedCidrs entry %q uses bracketed IPv6 syntax, but the runtime requires bare IPv6 addresses/CIDRs (for example fd00::/8 or ::1/128)" $entry) -}}
{{- end -}}
{{- if not (include "ferrum-gateway.validAdminCidrEntry" $entry) -}}
{{- $display := $entry | default "<empty>" -}}
{{- fail (printf "admin.allowedCidrs entry %q is not a valid IP address or CIDR; expected forms such as 10.0.0.0/8, 192.168.1.1, ::1, or fd00::/8" $display) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{/* EnvConfig::validate() rejects any FERRUM_ADMIN_BIND_ADDRESS that is not an
     IP literal (src/config/env_config.rs), so a hostname (localhost,
     admin.internal, host.docker.internal, ...) boots and then exits. Reject any
     non-IP value at render with the IP to use instead. */}}
{{- if eq (lower $bind) "localhost" -}}
{{- fail "admin.bindAddress=localhost is rejected: the binary requires FERRUM_ADMIN_BIND_ADDRESS to be an IP literal and exits otherwise. Use 127.0.0.1 (or ::1) for the loopback default, or 0.0.0.0/:: to expose admin through a Service." -}}
{{- end -}}
{{- if and $bind (not (include "ferrum-gateway.isIpLiteral" $bind)) -}}
{{- fail (printf "admin.bindAddress=%q is not an IP literal: the binary requires FERRUM_ADMIN_BIND_ADDRESS to parse as an IP address (e.g. 127.0.0.1, ::1, 0.0.0.0, ::) and exits otherwise. Use an IP literal, not a hostname." $bind) -}}
{{- end -}}
{{- $loopback := include "ferrum-gateway.isLoopbackBind" $bind -}}
{{- $adminHttpPort := include "ferrum-gateway.adminHttpPort" . -}}
{{- $adminSvc := $admin.service | default dict -}}
{{- if and $adminSvc.enabled $loopback -}}
{{- fail "admin.service.enabled=true requires admin.bindAddress to be a non-loopback address (e.g. 0.0.0.0 or ::); a loopback-bound admin listener is not reachable through a Service" -}}
{{- end -}}
{{- if and (not $loopback) (or (eq $mode "database") (eq $mode "cp")) (ne ($adminHttpPort | toString) "0") -}}
{{- $allowedCidrs := trim $adminAllowedCidrs -}}
{{- $permitsAll := include "ferrum-gateway.adminAllowlistPermitsAll" $allowedCidrs -}}
{{- $hasEffectiveAllowlist := and $allowedCidrs (not $permitsAll) -}}
{{/* admin.allowInsecureHttp is protection only together with a NetworkPolicy
     (issue #7801): the chart's own (networkPolicy.enabled=true) or one the
     operator manages outside the chart and acknowledges with
     admin.externalNetworkPolicy=true. On its own it would publish the writable
     admin API in plaintext to every pod in the cluster. */}}
{{- $networkPolicy := .Values.networkPolicy | default dict -}}
{{- $insecureIsolated := or $networkPolicy.enabled $admin.externalNetworkPolicy -}}
{{- $hasProtection := or $hasEffectiveAllowlist (and $admin.allowInsecureHttp $insecureIsolated) -}}
{{- if not $hasProtection -}}
{{- if $admin.allowInsecureHttp -}}
{{- fail (printf "mode=%s: admin.allowInsecureHttp=true needs a NetworkPolicy isolating the non-loopback plaintext admin listener. Set networkPolicy.enabled=true (with networkPolicy.allowedNamespaceSelectors/allowedPodSelectors for the peers that may reach admin), or set admin.externalNetworkPolicy=true if a NetworkPolicy you manage outside this chart already restricts admin ingress. Alternatively use admin.allowedCidrs or TLS-only admin with ports.adminHttp=0." $mode) -}}
{{- end -}}
{{- if $permitsAll -}}
{{- fail "admin.allowedCidrs permits every address in an IP family (for example via /0, an IPv4-mapped /96, or a full-coverage CIDR union), which does not restrict a non-loopback plaintext admin listener. Use a narrower allowlist, TLS-only admin with ports.adminHttp=0, or admin.allowInsecureHttp=true with networkPolicy.enabled=true for local development." -}}
{{- end -}}
{{- fail (printf "mode=%s hard-fails on a non-loopback plaintext admin bind. Set one of: admin.allowedCidrs, admin TLS (tls.admin Secret or complete FERRUM_ADMIN_TLS_{CERT,KEY}_SOURCE pair + ports.adminHttp=0), or admin.allowInsecureHttp=true with networkPolicy.enabled=true" $mode) -}}
{{- end -}}
{{- end -}}
{{/* The admin accept loop applies allowedCidrs to in-pod probes like every other
     source. Require the source address the listener actually observes whenever
     at least one computed handler is active. */}}
{{- $probes := .Values.probes | default dict -}}
{{- $startup := $probes.startup | default dict -}}
{{- $liveness := $probes.liveness | default dict -}}
{{- $readiness := $probes.readiness | default dict -}}
{{- $defaultLiveProbe := and (or $startup.enabled $liveness.enabled) (not ($liveness.override | default dict)) -}}
{{- $defaultReadyProbe := and $readiness.enabled (not ($readiness.override | default dict)) -}}
{{/* ports.adminHttp=0 switches the computed exec probes to `health --tls`
     (admin HTTPS :9443), but the serving modes only start admin HTTPS when admin
     TLS material is configured (src/modes/*.rs). Without it there is no admin
     listener and the kubelet restart-loops the pod. Require admin TLS. */}}
{{- if and (eq ($adminHttpPort | toString) "0") (or $defaultLiveProbe $defaultReadyProbe) -}}
{{- $adminTls := $tlsAll.admin | default dict -}}
{{- $adminTlsSet := include "ferrum-gateway.serverTlsConfigured" (dict "root" . "surface" $adminTls "certSource" "FERRUM_ADMIN_TLS_CERT_SOURCE" "keySource" "FERRUM_ADMIN_TLS_KEY_SOURCE") -}}
{{/* Both admin ports disabled means no admin listener at all, yet the computed
     probes still run `health --tls` and dial a nonexistent admin port, so the
     kubelet restart-loops the pod. Require an active admin listener. */}}
{{- if eq (include "ferrum-gateway.adminHttpsPort" . | toString) "0" -}}
{{- fail "ports.adminHttp=0 and ports.adminHttps=0 disable every admin listener, but the computed probes still run `ferrum-edge health` against the admin API and would restart-loop the pod. Enable an admin listener (ports.adminHttp or ports.adminHttps), or override/disable every computed probe (probes.liveness.override + probes.readiness.override, or disable startup/liveness/readiness)." -}}
{{- end -}}
{{- if not $adminTlsSet -}}
{{- fail "ports.adminHttp=0 makes the computed probes target admin HTTPS (:9443), but admin HTTPS only serves when a complete cert/key pair is configured. Set tls.admin.enabled=true with tls.admin.secretName, supply FERRUM_ADMIN_TLS_CERT_SOURCE + FERRUM_ADMIN_TLS_KEY_SOURCE, or override/disable every computed probe (probes.liveness.override + probes.readiness.override, or disable startup/liveness/readiness)." -}}
{{- end -}}
{{/* Admin mTLS configured either by the chart's Secret key or through the
     supported *_SOURCE env makes the HTTPS listener demand a client certificate.
     The computed CLI probes cannot present one, so require custom handlers. */}}
{{- $adminClientCaSource := include "ferrum-gateway.tlsSourceConfigured" (dict "root" . "name" "FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_SOURCE") -}}
{{- $adminClientCaPath := and $adminTls.enabled $adminTls.secretName $adminTls.clientCaKey -}}
{{- if or $adminClientCaPath $adminClientCaSource -}}
{{- fail "ports.adminHttp=0 with admin mTLS (tls.admin.clientCaKey or FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_SOURCE set) makes the admin HTTPS listener require a client certificate, but the computed exec probes run `ferrum-edge health --tls` and cannot present one, so they fail the handshake and restart-loop the pod. Override every computed probe with a handler that presents a client cert (probes.liveness.override + probes.readiness.override), disable startup/liveness/readiness, or keep a plaintext loopback admin listener (ports.adminHttp>0)." -}}
{{- end -}}
{{- end -}}
{{- if and (trim $adminAllowedCidrs) (or $defaultLiveProbe $defaultReadyProbe) -}}
{{/* The dial destination and observed TCP source normally match. Linux is the
     exception for a concrete 127/8 destination: it selects 127.0.0.1 as source.
     Validate the observed source rather than assuming the dial host is the peer. */}}
{{- $probeHost := include "ferrum-gateway.probeHost" . -}}
{{- $probeSource := include "ferrum-gateway.probeSource" . -}}
{{- $probeIsV6 := contains ":" $probeSource -}}
{{- /* A mapped bind is served by an IPv6 socket, so the listener sees the probe
     as the mapped peer (`::ffff:127.0.0.1`) and the runtime matches it against
     IPv4 rules and ordinary IPv6 rules alike. Check that form; the dotted
     source stays the diagnostic. */ -}}
{{- $probePeer := $probeSource -}}
{{- if include "ferrum-gateway.ipv4MappedToInt" $probeHost -}}{{- $probePeer = printf "::ffff:%s" $probeSource -}}{{- end -}}
{{- $hasProbeSource := include "ferrum-gateway.adminAllowlistContainsIp" (dict "ip" $probePeer "allowedCidrs" $adminAllowedCidrs) -}}
{{- if not $hasProbeSource -}}
{{- $probeCidr := ternary (printf "%s/128" $probeSource) (printf "%s/32" $probeSource) $probeIsV6 -}}
{{- fail (printf "admin.allowedCidrs must include %s (or bare %s) while the default exec probes are enabled; the computed exec probes dial admin host %s from source %s and the admin TCP allowlist otherwise drops the in-pod health checks. Add the exact probe source (or a covering CIDR) or override/disable every computed probe handler." $probeCidr $probeSource $probeHost $probeSource) -}}
{{- end -}}
{{- end -}}
{{/* Graceful shutdown budget (proxy path in src/modes/database.rs; the other
     modes run the same steps or a subset, and every mode has the audit step):
     FERRUM_SHUTDOWN_DRAIN_SECONDS wait (default 30; 0 skips the wait). The
       HTTP/3 listener drain/close and the global drain run one after the
       other but share the absolute deadline published by ShutdownSender with
       the shutdown broadcast, so the drain budget is counted once.
     + unix transport-pool tail (DRIVER_DRAIN 5s + REAP 1s in unix_backend_pool.rs)
     + background task join (5s)
     + audit flush (clamp(drain, 5, 60)s; every mode: database/cp drain to the
       database, file/dp deliver locally retained events)
     + observability delivery (FERRUM_LOG_SHUTDOWN_DRAIN_TIMEOUT_MS default 2s)
     + 5s slack for plugin finalizers (chargeback/kafka)
     Default total: 30+6+5+30+2+5 = 78s. Use presence (not truthiness) checks so
     an intentional drain of 0 is honored. A null shutdownDrainSeconds omits
     FERRUM_SHUTDOWN_DRAIN_SECONDS, so the binary falls back to its 30s default
     (shutdown_drain_seconds in src/config/env_config.rs). */}}
{{- $drain := .Values.shutdownDrainSeconds -}}
{{- $effectiveDrain := 30 -}}
{{- if not (kindIs "invalid" $drain) -}}{{- $effectiveDrain = int $drain -}}{{- end -}}
{{/* Post-SIGTERM budget the binary consumes before the process can exit. Issue
     #4170 expands this term with the transport-pool tail, background join,
     audit flush, observability delivery, and finalizer slack; issue #4154 only
     adds the two pre-SIGTERM/pre-close terms below on top of whatever it
     computes, so the two changes compose instead of contradicting. */}}
{{- $auditBudget := $effectiveDrain -}}
{{- if lt $auditBudget 5 -}}{{- $auditBudget = 5 -}}{{- end -}}
{{- if gt $auditBudget 60 -}}{{- $auditBudget = 60 -}}{{- end -}}
{{- $shutdownBudget := add $effectiveDrain (add 6 (add 5 (add $auditBudget (add 2 5)))) -}}
{{/* preStop runs BEFORE SIGTERM but is billed to the SAME
     terminationGracePeriodSeconds clock, so it is additive, not free
     (Kubernetes starts the grace clock at deletion). preDrain then holds the
     accept loops open AFTER SIGTERM and before the drain, so it is additive
     too. Both default the pod's grace period upward rather than silently
     truncating the shutdown. */}}
{{- $preStop := int (.Values.shutdownPreStopSeconds | default 0) -}}
{{- $kubeMajor := atoi (regexReplaceAll "[^0-9].*$" (.Capabilities.KubeVersion.Major | toString) "") -}}
{{- $kubeMinor := atoi (regexReplaceAll "[^0-9].*$" (.Capabilities.KubeVersion.Minor | toString) "") -}}
{{/* helm template without --kube-version advertises 1.20.0. That sentinel is
     not a real cluster; skip it so GitOps/client renders still emit the 1.29+
     SleepAction default. --kube-version 1.28.0 and real <1.29 clusters fail.
     Same rule as ferrum-mesh.validateSleepActionSupported. */}}
{{- $helmTemplateDefaultKube := and (eq $kubeMajor 1) (eq $kubeMinor 20) -}}
{{- $sleepUnsupported := and (not $helmTemplateDefaultKube) (or (lt $kubeMajor 1) (and (eq $kubeMajor 1) (lt $kubeMinor 29))) -}}
{{- if and (gt $preStop 0) $sleepUnsupported -}}
{{- $probes := .Values.probes | default dict -}}
{{- $readiness := $probes.readiness | default dict -}}
{{- $failureThreshold := int ($readiness.failureThreshold | default 3) -}}
{{- $periodSeconds := int ($readiness.periodSeconds | default 10) -}}
{{- $preDrainBudget := mul $failureThreshold $periodSeconds -}}
{{- fail (printf "shutdownPreStopSeconds=%d renders lifecycle.preStop.sleep (SleepAction), which requires Kubernetes 1.29+ (GA in 1.30); cluster version is %s. On older clusters set shutdownPreStopSeconds: 0 and raise shutdownPreDrainSeconds to probes.readiness.failureThreshold x periodSeconds (%d x %d = %ds) instead." $preStop .Capabilities.KubeVersion.Version $failureThreshold $periodSeconds $preDrainBudget) -}}
{{- end -}}
{{- $preDrain := int (.Values.shutdownPreDrainSeconds | default 0) -}}
{{- $minGrace := add $preStop (add $preDrain $shutdownBudget) -}}
{{- $grace := .Values.terminationGracePeriodSeconds -}}
{{/* A null grace period renders an empty terminationGracePeriodSeconds, so the
     pod gets Kubernetes' 30s default, below every possible minimum. Same rule as
     ferrum-mesh.validateShutdown. */}}
{{- if kindIs "invalid" $grace -}}
{{- fail (printf "terminationGracePeriodSeconds is required (minimum %d = preStop %ds + preDrain %ds + shutdown budget %ds)" $minGrace $preStop $preDrain $shutdownBudget) -}}
{{- end -}}
{{- if lt (int $grace) $minGrace -}}
{{- fail (printf "terminationGracePeriodSeconds (%d) must be at least %d (preStop %ds + preDrain %ds + shutdown budget %ds, where the shutdown budget is drain %ds + transport pool 6s + background 5s + audit %ds + observability 2s + finalizer slack 5s); a null shutdownDrainSeconds uses the binary's 30s default" (int $grace) $minGrace $preStop $preDrain $shutdownBudget $effectiveDrain $auditBudget) -}}
{{- end -}}
{{- include "ferrum-gateway.validateMetrics" . -}}
{{- include "ferrum-gateway.validateStreamPorts" . -}}
{{- end -}}

{{/* streamPorts[] must not collide with the chart's own container ports
     (issue #7803). The API server rejects a Deployment whose container lists
     the same (containerPort, protocol) or the same port name twice, but only
     at apply time and with an error that does not mention streamPorts. Fail at
     render and name the entry instead.
     A built-in port number is refused for either protocol: the binary reserves
     the proxy/admin listener ports and, in cp mode, the CP gRPC port for its
     own listeners (EnvConfig::reserved_gateway_ports) and rejects a stream
     proxy whose listen_port is one of them, so such an entry could never carry
     traffic. An omitted or null ports.* key leaves the FERRUM_*_PORT env unset,
     so the binary's default port is the reserved one. One exception: UDP on
     the HTTPS proxy port is the QUIC listener's own port, which a
     valueFrom-sourced FERRUM_ENABLE_HTTP3 install must hand-add (see extraEnv
     in values.yaml); it is refused only when the chart already declares
     proxy-h3-udp. Built-in port NAMES are refused only when the chart renders
     that built-in port. */}}
{{- define "ferrum-gateway.validateStreamPorts" -}}
{{- $ports := .Values.ports | default dict -}}
{{- $isCp := eq .Values.mode "cp" -}}
{{- $defaults := dict "proxyHttp" "8000" "proxyHttps" "8443" "adminHttp" "9000" "adminHttps" "9443" -}}
{{- $effective := dict -}}
{{- $reserved := dict -}}
{{- range $key := list "proxyHttp" "proxyHttps" "adminHttp" "adminHttps" -}}
{{- $value := get $defaults $key -}}
{{- if and (hasKey $ports $key) (not (kindIs "invalid" (get $ports $key))) -}}
{{- $value = get $ports $key | toString -}}
{{- end -}}
{{- $_ := set $effective $key $value -}}
{{- if ne $value "0" -}}
{{- $_ := set $reserved $value (printf "ports.%s" $key) -}}
{{- end -}}
{{- end -}}
{{- $grpcPort := include "ferrum-gateway.cpGrpcPort" . | toString -}}
{{- if and $isCp (ne $grpcPort "0") -}}
{{- $_ := set $reserved $grpcPort "ports.cpGrpc" -}}
{{- end -}}
{{/* Built-in container ports deployment.yaml renders, by name. */}}
{{- $rendered := dict -}}
{{- range $key, $name := dict "proxyHttp" "proxy-http" "proxyHttps" "proxy-https" "adminHttp" "admin-http" "adminHttps" "admin-https" -}}
{{- if and (hasKey $ports $key) (ne (get $ports $key | toString) "0") -}}
{{- $_ := set $rendered $name (get $ports $key | toString) -}}
{{- end -}}
{{- end -}}
{{- if and (hasKey $rendered "proxy-https") (eq (include "ferrum-gateway.http3Enabled" .) "true") -}}
{{- $_ := set $rendered "proxy-h3-udp" (get $rendered "proxy-https") -}}
{{- end -}}
{{- if and $isCp (ne $grpcPort "0") -}}
{{- $_ := set $rendered "grpc" $grpcPort -}}
{{- end -}}
{{- $seenPorts := dict -}}
{{- $seenNames := dict -}}
{{- range $i, $sp := .Values.streamPorts | default list -}}
{{- $port := $sp.containerPort | toString -}}
{{- $protocol := $sp.protocol | default "TCP" -}}
{{- $name := $sp.name | toString -}}
{{/* Kubernetes requires a container port name to be an IANA_SVC_NAME (at most
     15 lowercase alphanumerics or '-', at least one letter, no leading,
     trailing or doubled '-'). Checking it here also makes the name comparisons
     below exact: deployment.yaml renders the name unquoted, so a value with
     surrounding whitespace or quote characters would otherwise be rewritten by
     YAML into a different (possibly colliding) name. */}}
{{- if not (and (le (len $name) 15) (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?$" $name) (regexMatch "[a-z]" $name) (not (contains "--" $name))) -}}
{{- fail (printf "streamPorts[%d].name=%q is not a valid Kubernetes port name: use at most 15 lowercase letters, digits and single '-' (not at the start or end), with at least one letter" $i $name) -}}
{{- end -}}
{{- $quicPort := and (eq $protocol "UDP") (eq $port (get $effective "proxyHttps")) -}}
{{- if and $quicPort (hasKey $rendered "proxy-h3-udp") -}}
{{- fail (printf "streamPorts[%d] declares %s/UDP, which the chart already renders as the proxy-h3-udp container port for HTTP/3; remove the entry" $i $port) -}}
{{- end -}}
{{- if and (hasKey $reserved $port) (not $quicPort) -}}
{{- fail (printf "streamPorts[%d].containerPort=%s collides with %s (%s), a port the gateway reserves for its own listener; the binary refuses a stream proxy on it and Kubernetes rejects a duplicate container port. Use a different port for the stream listener." $i $port (get $reserved $port) $port) -}}
{{- end -}}
{{- $portKey := printf "%s/%s" $port $protocol -}}
{{- if hasKey $seenPorts $portKey -}}
{{- fail (printf "streamPorts[%d] repeats containerPort %s/%s already declared by streamPorts[%s]; each (containerPort, protocol) pair may appear once" $i $port $protocol (get $seenPorts $portKey)) -}}
{{- end -}}
{{- $_ := set $seenPorts $portKey (toString $i) -}}
{{- if hasKey $rendered $name -}}
{{- fail (printf "streamPorts[%d].name=%q is the name of a container port the chart already renders; choose another name" $i $name) -}}
{{- end -}}
{{- if hasKey $seenNames $name -}}
{{- fail (printf "streamPorts[%d].name=%q is already used by streamPorts[%s]; container port names must be unique" $i $name (get $seenNames $name)) -}}
{{- end -}}
{{- $_ := set $seenNames $name (toString $i) -}}
{{- end -}}
{{- end -}}

{{/* ---------------------------------------------------------------------------
Env assembly.
--------------------------------------------------------------------------- */}}
{{/* Canonical set of every FERRUM_* env the chart renders from first-class
     values. Overriding any of these through env/extraEnv desyncs the rendered
     probes, Services, ports, or Secret wiring from the running process, so both
     env passthroughs reject them. Keep this list the single source of truth. */}}
{{- define "ferrum-gateway.reservedEnv" -}}
FERRUM_MODE FERRUM_NAMESPACE FERRUM_DB_TYPE FERRUM_DB_URL FERRUM_ADMIN_JWT_SECRET FERRUM_CP_DP_GRPC_JWT_SECRET FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT FERRUM_DP_CP_GRPC_URLS FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS FERRUM_DP_CONFIG_MAX_STALE_SECONDS FERRUM_DP_CONFIG_STALE_ACTION FERRUM_CP_GRPC_LISTEN_ADDR FERRUM_CP_NAMESPACES FERRUM_CP_REQUIRE_NAMESPACE_CLAIM FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH FERRUM_CP_DP_GRPC_JWT_KEY_ID FERRUM_FILE_CONFIG_PATH FERRUM_PROXY_HTTP_PORT FERRUM_PROXY_HTTPS_PORT FERRUM_ADMIN_HTTP_PORT FERRUM_ADMIN_HTTPS_PORT FERRUM_ADMIN_BIND_ADDRESS FERRUM_ADMIN_ALLOWED_CIDRS FERRUM_ALLOW_INSECURE_ADMIN_HTTP FERRUM_METRICS_BEARER_TOKEN FERRUM_METRICS_ALLOWED_CIDRS FERRUM_SHUTDOWN_DRAIN_SECONDS FERRUM_SHUTDOWN_PREDRAIN_SECONDS FERRUM_FRONTEND_TLS_CERT_PATH FERRUM_FRONTEND_TLS_KEY_PATH FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH FERRUM_ADMIN_TLS_CERT_PATH FERRUM_ADMIN_TLS_KEY_PATH FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH FERRUM_BACKEND_TLS_CLIENT_CERT_PATH FERRUM_BACKEND_TLS_CLIENT_KEY_PATH FERRUM_CP_GRPC_TLS_CERT_PATH FERRUM_CP_GRPC_TLS_KEY_PATH FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH FERRUM_DP_GRPC_TLS_CA_CERT_PATH FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH FERRUM_K8S_CONTROLLER_ENABLED FERRUM_K8S_POD_DISCOVERY_ENABLED FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM
{{- end -}}

{{- define "ferrum-gateway.modeEnv" -}}
{{- $mode := .Values.mode -}}
- name: FERRUM_MODE
  value: {{ $mode | quote }}
{{- if .Values.ferrumNamespace }}
- name: FERRUM_NAMESPACE
  value: {{ .Values.ferrumNamespace | quote }}
{{- end }}
{{- if or (eq $mode "database") (eq $mode "cp") }}
- name: FERRUM_DB_TYPE
  value: {{ .Values.database.type | quote }}
{{- $dbUrlFileCount := include "ferrum-gateway.secretFileSourceCount" (dict "root" . "envName" "FERRUM_DB_URL") | int }}
{{- if eq $dbUrlFileCount 0 }}
{{ include "ferrum-gateway.renderDbUrlEnv" . }}
{{- end }}
{{- end }}
{{- if include "ferrum-gateway.sourceConfigured" (.Values.admin.jwtSecret | default dict) }}
{{ include "ferrum-gateway.renderSecretEnv" (dict "name" "FERRUM_ADMIN_JWT_SECRET" "source" (.Values.admin.jwtSecret | default dict) "defaultKey" "admin-jwt-secret") }}
{{- end }}
{{- if .Values.admin.requireNamespaceClaim }}
- name: FERRUM_ADMIN_REQUIRE_NAMESPACE_CLAIM
  value: "true"
{{- end }}
{{- if eq $mode "cp" }}
{{- if include "ferrum-gateway.sourceConfigured" (.Values.grpc.jwtSecret | default dict) }}
{{ include "ferrum-gateway.renderSecretEnv" (dict "name" "FERRUM_CP_DP_GRPC_JWT_SECRET" "source" (.Values.grpc.jwtSecret | default dict) "defaultKey" "cp-dp-grpc-jwt-secret") }}
{{- end }}
- name: FERRUM_CP_GRPC_LISTEN_ADDR
  value: {{ include "ferrum-gateway.cpGrpcListenAddr" . | quote }}
{{- if .Values.cp.namespaces }}
- name: FERRUM_CP_NAMESPACES
  value: {{ .Values.cp.namespaces | quote }}
{{- end }}
{{- if .Values.cp.requireNamespaceClaim }}
- name: FERRUM_CP_REQUIRE_NAMESPACE_CLAIM
  value: "true"
{{- end }}
{{- if .Values.cp.trustBundlePath }}
- name: FERRUM_CP_DP_GRPC_TRUST_BUNDLE_PATH
  value: {{ .Values.cp.trustBundlePath | quote }}
{{- end }}
{{/* Issue #4384: override the in-cluster binary default (true when
     KUBERNETES_SERVICE_HOST is set). k8sController.enabled=true already failed
     render, so this path always disables the un-granted controller. */}}
- name: FERRUM_K8S_CONTROLLER_ENABLED
  value: "false"
- name: FERRUM_K8S_POD_DISCOVERY_ENABLED
  value: "false"
{{- end }}
{{- if eq $mode "dp" }}
- name: FERRUM_DP_CP_GRPC_URLS
  value: {{ .Values.dp.cpGrpcUrls | quote }}
{{- if include "ferrum-gateway.sourceConfigured" (.Values.grpc.jwtSecret | default dict) }}
{{ include "ferrum-gateway.renderSecretEnv" (dict "name" "FERRUM_CP_DP_GRPC_JWT_SECRET" "source" (.Values.grpc.jwtSecret | default dict) "defaultKey" "cp-dp-grpc-jwt-secret") }}
{{- end }}
{{/* Presence, not truthiness: failoverPrimaryRetrySeconds=0 disables primary-CP
     retry and must render, else the binary falls back to its 300s default. An
     empty string means "unset" (the value default) and is also omitted. */}}
{{- if and (not (kindIs "invalid" .Values.dp.failoverPrimaryRetrySeconds)) (ne (.Values.dp.failoverPrimaryRetrySeconds | toString) "") }}
- name: FERRUM_DP_CP_FAILOVER_PRIMARY_RETRY_SECS
  value: {{ .Values.dp.failoverPrimaryRetrySeconds | quote }}
{{- end }}
{{/* Presence, not truthiness: configMaxStaleSeconds=0 disables the bound and
     must render; empty string means "unset" (binary 3600s default). */}}
{{- if and (not (kindIs "invalid" .Values.dp.configMaxStaleSeconds)) (ne (.Values.dp.configMaxStaleSeconds | toString) "") }}
- name: FERRUM_DP_CONFIG_MAX_STALE_SECONDS
  value: {{ .Values.dp.configMaxStaleSeconds | quote }}
{{- end }}
{{- if and (not (kindIs "invalid" .Values.dp.configStaleAction)) (ne (.Values.dp.configStaleAction | toString) "") }}
- name: FERRUM_DP_CONFIG_STALE_ACTION
  value: {{ .Values.dp.configStaleAction | quote }}
{{- end }}
{{- end }}
{{- if and (eq $mode "dp") (.Values.grpc | default dict).jwtKeyId }}
- name: FERRUM_CP_DP_GRPC_JWT_KEY_ID
  value: {{ .Values.grpc.jwtKeyId | quote }}
{{- end }}
{{- if and (or (eq $mode "cp") (eq $mode "dp")) (.Values.grpc | default dict).allowPlaintext }}
- name: FERRUM_CP_DP_GRPC_ALLOW_PLAINTEXT
  value: "true"
{{- end }}
{{- if eq $mode "file" }}
- name: FERRUM_FILE_CONFIG_PATH
  value: {{ include "ferrum-gateway.fileConfigPath" . | quote }}
{{- end }}
{{- end -}}

{{- define "ferrum-gateway.cpGrpcPort" -}}
{{- $ports := .Values.ports | default dict -}}
{{- if hasKey $ports "cpGrpc" -}}{{- $ports.cpGrpc -}}{{- else -}}50051{{- end -}}
{{- end -}}

{{/* Effective DP stale-config bound for NOTES and operator messaging. */}}
{{/* Presence, not truthiness: `default ""` would rewrite an explicit 0 (the
     unsafe "no bound" opt-in) back to the 3600 default and make NOTES disagree
     with the env var the deployment actually renders. */}}
{{- define "ferrum-gateway.dpConfigMaxStaleSecondsEffective" -}}
{{- $v := (.Values.dp | default dict).configMaxStaleSeconds -}}
{{- if or (kindIs "invalid" $v) (eq ($v | toString) "") -}}
3600
{{- else -}}
{{- $v -}}
{{- end -}}
{{- end -}}

{{- define "ferrum-gateway.dpConfigStaleActionEffective" -}}
{{- $v := (.Values.dp | default dict).configStaleAction | default "" | toString -}}
{{- if eq $v "" -}}
fail_closed
{{- else -}}
{{- $v -}}
{{- end -}}
{{- end -}}

{{/* FERRUM_CP_GRPC_LISTEN_ADDR. IPv6 literal binds MUST be bracketed: the runtime
     parses this with SocketAddr::parse (cp_grpc_socket_addr), which requires
     [::]:50051, not :::50051. Port 0 keeps the listener disabled per the runtime. */}}
{{- define "ferrum-gateway.cpGrpcListenAddr" -}}
{{- $host := .Values.cp.grpcBindAddress | default "0.0.0.0" -}}
{{- $host = $host | trimPrefix "[" | trimSuffix "]" -}}
{{- if contains ":" $host -}}
{{- $host = printf "[%s]" $host -}}
{{- end -}}
{{- printf "%s:%v" $host (include "ferrum-gateway.cpGrpcPort" .) -}}
{{- end -}}

{{/* Proxy / admin port + bind env. Ports set to 0 disable the listener. */}}
{{- define "ferrum-gateway.portEnv" -}}
{{- $ports := .Values.ports | default dict -}}
{{- if hasKey $ports "proxyHttp" }}
- name: FERRUM_PROXY_HTTP_PORT
  value: {{ $ports.proxyHttp | quote }}
{{- end }}
{{- if hasKey $ports "proxyHttps" }}
- name: FERRUM_PROXY_HTTPS_PORT
  value: {{ $ports.proxyHttps | quote }}
{{- end }}
{{- if hasKey $ports "adminHttp" }}
- name: FERRUM_ADMIN_HTTP_PORT
  value: {{ $ports.adminHttp | quote }}
{{- end }}
{{- if hasKey $ports "adminHttps" }}
- name: FERRUM_ADMIN_HTTPS_PORT
  value: {{ $ports.adminHttps | quote }}
{{- end }}
{{- $admin := .Values.admin | default dict }}
{{- if $admin.bindAddress }}
- name: FERRUM_ADMIN_BIND_ADDRESS
  value: {{ $admin.bindAddress | quote }}
{{- end }}
{{- if $admin.allowedCidrs }}
- name: FERRUM_ADMIN_ALLOWED_CIDRS
  value: {{ $admin.allowedCidrs | quote }}
{{- end }}
{{- if $admin.allowInsecureHttp }}
- name: FERRUM_ALLOW_INSECURE_ADMIN_HTTP
  value: "true"
{{- end }}
{{- end -}}

{{/* Shutdown drain env (pairs with terminationGracePeriodSeconds). Presence, not
     truthiness: a documented 0 (skip draining) must still emit the env, else the
     binary falls back to its 30s default. */}}
{{- define "ferrum-gateway.shutdownEnv" -}}
{{- if not (kindIs "invalid" .Values.shutdownDrainSeconds) }}
- name: FERRUM_SHUTDOWN_DRAIN_SECONDS
  value: {{ .Values.shutdownDrainSeconds | quote }}
{{- end }}
{{- if not (kindIs "invalid" .Values.shutdownPreDrainSeconds) }}
- name: FERRUM_SHUTDOWN_PREDRAIN_SECONDS
  value: {{ .Values.shutdownPreDrainSeconds | quote }}
{{- end }}
{{- end -}}

{{/* Metrics auth env (FERRUM_METRICS_*). Only rendered when metrics.enabled. */}}
{{- define "ferrum-gateway.metricsEnv" -}}
{{- if .Values.metrics.enabled }}
{{- $metrics := .Values.metrics | default dict -}}
{{- if $metrics.allowedCidrs }}
- name: FERRUM_METRICS_ALLOWED_CIDRS
  value: {{ $metrics.allowedCidrs | quote }}
{{- end }}
{{- if include "ferrum-gateway.sourceConfigured" ($metrics.bearerToken | default dict) }}
{{ include "ferrum-gateway.renderSecretEnv" (dict "name" "FERRUM_METRICS_BEARER_TOKEN" "source" ($metrics.bearerToken | default dict) "defaultKey" "metrics-bearer-token") }}
{{- end }}
{{- end }}
{{- end -}}

{{/* Validate optional metrics subtree. */}}
{{- define "ferrum-gateway.validateMetrics" -}}
{{- if .Values.metrics.enabled -}}
{{- $metrics := .Values.metrics | default dict -}}
{{- $allowedCidrs := trim ($metrics.allowedCidrs | default "") -}}
{{- if $allowedCidrs -}}
{{- range $raw := splitList "," $allowedCidrs -}}
{{- $entry := trim $raw -}}
{{- if or (contains "[" $entry) (contains "]" $entry) -}}
{{- fail (printf "metrics.allowedCidrs entry %q uses bracketed IPv6 syntax, but the runtime requires bare IPv6 addresses/CIDRs (for example fd00::/8 or ::1/128)" $entry) -}}
{{- end -}}
{{- if not (include "ferrum-gateway.validAdminCidrEntry" $entry) -}}
{{- $display := $entry | default "<empty>" -}}
{{- fail (printf "metrics.allowedCidrs entry %q is not a valid IP address or CIDR; expected forms such as 10.0.0.0/8, 192.168.1.1, ::1, or fd00::/8" $display) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $bearer := $metrics.bearerToken | default dict -}}
{{- include "ferrum-gateway.validateOneSource" (dict "label" "metrics.bearerToken" "source" $bearer "optional" true "root" . "envName" "FERRUM_METRICS_BEARER_TOKEN") -}}
{{- $hasBearer := include "ferrum-gateway.sourceConfigured" $bearer -}}
{{- if and (not $allowedCidrs) (not $hasBearer) -}}
{{- fail "metrics.enabled requires metrics.bearerToken (value, existingSecret.name, or valueFrom) or a non-empty metrics.allowedCidrs so /metrics scrapes can be authorized" -}}
{{- end -}}
{{- $sm := $metrics.serviceMonitor | default dict -}}
{{- if $sm.enabled -}}
{{- $admin := .Values.admin | default dict -}}
{{- $bind := $admin.bindAddress | default "" -}}
{{- $loopback := include "ferrum-gateway.isLoopbackBind" $bind -}}
{{- $adminSvc := $admin.service | default dict -}}
{{- if not $adminSvc.enabled -}}
{{- fail "metrics.serviceMonitor.enabled=true requires admin.service.enabled=true so Prometheus can reach /metrics through the admin ClusterIP Service; the chart does not auto-expose admin on the pod IP" -}}
{{- end -}}
{{- if $loopback -}}
{{- fail "metrics.serviceMonitor.enabled=true requires a non-loopback admin.bindAddress (e.g. 0.0.0.0 or ::); loopback-bound admin is not reachable through a Service" -}}
{{- end -}}
{{- $bearerSecret := ($bearer.existingSecret | default dict).name | default "" -}}
{{- if and (not $allowedCidrs) (not $bearerSecret) -}}
{{- fail "metrics.serviceMonitor.enabled=true without metrics.allowedCidrs requires metrics.bearerToken.existingSecret.name so the ServiceMonitor can attach Bearer authorization (inline bearerToken.value wires the pod env only — create the Secret out-of-band)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* TLS path env for each enabled surface. */}}
{{- define "ferrum-gateway.tlsEnv" -}}
{{- $tls := .Values.tls | default dict -}}
{{- $f := $tls.frontend | default dict -}}
{{- if and $f.enabled $f.secretName }}
- name: FERRUM_FRONTEND_TLS_CERT_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($f.mountPath | default "/etc/ferrum/tls/frontend")) ($f.certKey | default "tls.crt") | quote }}
- name: FERRUM_FRONTEND_TLS_KEY_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($f.mountPath | default "/etc/ferrum/tls/frontend")) ($f.keyKey | default "tls.key") | quote }}
{{- if $f.clientCaKey }}
- name: FERRUM_FRONTEND_TLS_CLIENT_CA_BUNDLE_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($f.mountPath | default "/etc/ferrum/tls/frontend")) $f.clientCaKey | quote }}
{{- end }}
{{- end }}
{{- $a := $tls.admin | default dict -}}
{{- if and $a.enabled $a.secretName }}
- name: FERRUM_ADMIN_TLS_CERT_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($a.mountPath | default "/etc/ferrum/tls/admin")) ($a.certKey | default "tls.crt") | quote }}
- name: FERRUM_ADMIN_TLS_KEY_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($a.mountPath | default "/etc/ferrum/tls/admin")) ($a.keyKey | default "tls.key") | quote }}
{{- if $a.clientCaKey }}
- name: FERRUM_ADMIN_TLS_CLIENT_CA_BUNDLE_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($a.mountPath | default "/etc/ferrum/tls/admin")) $a.clientCaKey | quote }}
{{- end }}
{{- end }}
{{- $b := $tls.backend | default dict -}}
{{- if and $b.enabled $b.secretName }}
- name: FERRUM_BACKEND_TLS_CLIENT_CERT_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($b.mountPath | default "/etc/ferrum/tls/backend")) ($b.clientCertKey | default "tls.crt") | quote }}
- name: FERRUM_BACKEND_TLS_CLIENT_KEY_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($b.mountPath | default "/etc/ferrum/tls/backend")) ($b.clientKeyKey | default "tls.key") | quote }}
{{- end }}
{{- if eq .Values.mode "cp" }}
{{- $cg := $tls.cpGrpc | default dict -}}
{{- if and $cg.enabled $cg.secretName }}
- name: FERRUM_CP_GRPC_TLS_CERT_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($cg.mountPath | default "/etc/ferrum/tls/cp-grpc")) ($cg.certKey | default "tls.crt") | quote }}
- name: FERRUM_CP_GRPC_TLS_KEY_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($cg.mountPath | default "/etc/ferrum/tls/cp-grpc")) ($cg.keyKey | default "tls.key") | quote }}
{{- if $cg.clientCaKey }}
- name: FERRUM_CP_GRPC_TLS_CLIENT_CA_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($cg.mountPath | default "/etc/ferrum/tls/cp-grpc")) $cg.clientCaKey | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- if eq .Values.mode "dp" }}
{{- $dg := $tls.dpGrpc | default dict -}}
{{- if and $dg.enabled $dg.secretName }}
- name: FERRUM_DP_GRPC_TLS_CA_CERT_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($dg.mountPath | default "/etc/ferrum/tls/dp-grpc")) ($dg.caKey | default "ca.crt") | quote }}
{{- if $dg.clientCertKey }}
- name: FERRUM_DP_GRPC_TLS_CLIENT_CERT_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($dg.mountPath | default "/etc/ferrum/tls/dp-grpc")) $dg.clientCertKey | quote }}
- name: FERRUM_DP_GRPC_TLS_CLIENT_KEY_PATH
  value: {{ printf "%s/%s" (trimSuffix "/" ($dg.mountPath | default "/etc/ferrum/tls/dp-grpc")) ($dg.clientKeyKey | default "tls.key") | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/* External-secret _FILE-suffix env: mount a Secret key and point <VAR>_FILE at it. */}}
{{- define "ferrum-gateway.secretFileEnv" -}}
{{- range .Values.secretFileMounts }}
- name: {{ printf "%s_FILE" .name }}
  value: {{ printf "%s/%s" (trimSuffix "/" (.mountPath | default (printf "/etc/ferrum/secret-files/%s" (lower .name)))) (.secretKey | default "value") | quote }}
{{- end }}
{{- end -}}

{{/* User-supplied simple string env, with reserved keys rejected. The same
     reserved set is enforced against extraEnv (list form) so neither passthrough
     can shadow a chart-managed FERRUM_* var. */}}
{{- define "ferrum-gateway.userEnv" -}}
{{- $reserved := splitList " " (include "ferrum-gateway.reservedEnv" .) -}}
{{/* External-secret resolver suffixes (_VAULT/_AWS/_AZURE/_GCP/_FILE, see
     src/secrets/registry.rs) of a chart-managed base var resolve INTO that base
     var before config load. When the chart already renders the base directly
     (existingSecret / valueFrom / value / structured), a user-supplied suffixed
     source makes resolve_all_env_secrets() see multiple sources for one base key
     and abort startup ("Multiple secret sources configured for ..."). Reserve
     every suffixed form of every chart-managed FERRUM_* var so env/extraEnv
     cannot introduce a second, conflicting source the render guards can't see. */}}
{{- $suffixes := list "_VAULT" "_AWS" "_AZURE" "_GCP" "_FILE" -}}
{{- range $name := (splitList " " (include "ferrum-gateway.reservedEnv" .)) -}}
{{- range $sfx := $suffixes -}}
{{- $reserved = append $reserved (printf "%s%s" $name $sfx) -}}
{{- end -}}
{{- end -}}
{{/* secretFileMounts emit <name>_FILE env vars later in the container spec. Both
     the generated name AND its base must be reserved: setting the base directly
     alongside its _FILE source makes resolve_all_env_secrets() reject the two
     providers for one key. (Mount names may be any FERRUM_* var.) */}}
{{- range .Values.secretFileMounts -}}
{{- if .name -}}
{{- $reserved = append $reserved .name -}}
{{- $reserved = append $reserved (printf "%s_FILE" .name) -}}
{{- end -}}
{{- end -}}
{{- range $entry := .Values.extraEnv }}
{{- if has $entry.name $reserved }}
{{- fail (printf "extraEnv entry %s is managed by first-class chart values; set it through the dedicated value instead of extraEnv" $entry.name) }}
{{- end }}
{{- end }}
{{- range $name, $value := .Values.env }}
{{- if has $name $reserved }}
{{- fail (printf "env.%s is managed by first-class chart values; set it through the dedicated value instead of env" $name) }}
{{- end }}
- name: {{ $name }}
  value: {{ $value | quote }}
{{- end }}
{{- end -}}

{{/* ---------------------------------------------------------------------------
Volumes / mounts.
--------------------------------------------------------------------------- */}}
{{- define "ferrum-gateway.tlsVolumes" -}}
{{- $tls := .Values.tls | default dict -}}
{{- range $key, $section := $tls }}
{{- $s := $section | default dict }}
{{- if and $s.enabled $s.secretName }}
{{- if or (not (has $key (list "cpGrpc" "dpGrpc"))) (and (eq $key "cpGrpc") (eq $.Values.mode "cp")) (and (eq $key "dpGrpc") (eq $.Values.mode "dp")) }}
- name: {{ printf "tls-%s" ($key | kebabcase) }}
  secret:
    secretName: {{ $s.secretName | quote }}
    defaultMode: {{ $.Values.secretVolumeDefaultMode | default 288 }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "ferrum-gateway.tlsMounts" -}}
{{- $tls := .Values.tls | default dict -}}
{{- $defaults := dict "frontend" "/etc/ferrum/tls/frontend" "admin" "/etc/ferrum/tls/admin" "backend" "/etc/ferrum/tls/backend" "cpGrpc" "/etc/ferrum/tls/cp-grpc" "dpGrpc" "/etc/ferrum/tls/dp-grpc" -}}
{{- range $key, $section := $tls }}
{{- $s := $section | default dict }}
{{- if and $s.enabled $s.secretName }}
{{- if or (not (has $key (list "cpGrpc" "dpGrpc"))) (and (eq $key "cpGrpc") (eq $.Values.mode "cp")) (and (eq $key "dpGrpc") (eq $.Values.mode "dp")) }}
- name: {{ printf "tls-%s" ($key | kebabcase) }}
  mountPath: {{ $s.mountPath | default (get $defaults $key) | quote }}
  readOnly: true
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "ferrum-gateway.secretFileVolumes" -}}
{{- range $i, $m := .Values.secretFileMounts }}
- name: {{ printf "secret-file-%d" $i }}
  secret:
    secretName: {{ $m.secretName | quote }}
    defaultMode: {{ $.Values.secretVolumeDefaultMode | default 288 }}
    items:
      - key: {{ ($m.secretKey | default "value") | quote }}
        path: {{ ($m.secretKey | default "value") | quote }}
{{- end }}
{{- end -}}

{{- define "ferrum-gateway.secretFileMounts" -}}
{{- range $i, $m := .Values.secretFileMounts }}
- name: {{ printf "secret-file-%d" $i }}
  mountPath: {{ ($m.mountPath | default (printf "/etc/ferrum/secret-files/%s" (lower $m.name))) | quote }}
  readOnly: true
{{- end }}
{{- end -}}
