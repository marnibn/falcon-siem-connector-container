#!/usr/bin/env bash
# Entrypoint of the unofficial Falcon SIEM Connector image.
#
# Renders the connector configuration at start-up, then runs the connector in
# the foreground as PID 1. The configuration is the default shipped in the
# CrowdStrike package for FALCON_FORMAT, merged with, in increasing priority:
#   1. INI fragments mounted in /etc/falcon-siem-connector/conf.d/*.cfg
#   2. environment variables (credentials, API endpoint, syslog target)
# Credentials never end up in the image: the rendered file is written, mode
# 0600, to /run/falcon (mount a tmpfs/emptyDir there when the root filesystem
# is read-only).
set -euo pipefail

readonly CONNECTOR=/opt/crowdstrike/bin/cs.falconhoseclient
readonly PKG_ETC=/opt/crowdstrike/etc
readonly DATA_DIR=/var/log/crowdstrike/falconhoseclient
readonly RUN_DIR=/run/falcon
readonly CONFIG="${RUN_DIR}/cs.falconhoseclient.cfg"
readonly OVERLAY_DIR=/etc/falcon-siem-connector/conf.d

log() { printf '[entrypoint] %s\n' "$*" >&2; }
die() {
  log "ERROR: $*"
  exit 1
}

# load_secret NAME: read NAME from the file named in NAME_FILE (Docker or
# Kubernetes secrets) when set, then require a non-empty value.
load_secret() {
  local name=$1 file_var="${1}_FILE"
  if [[ -n ${!file_var:-} ]]; then
    [[ -r ${!file_var} ]] || die "${file_var}: cannot read ${!file_var}"
    printf -v "$name" '%s' "$(<"${!file_var}")"
  fi
  [[ -n ${!name:-} ]] || die "set ${name} or ${file_var}"
}

# kv KEY VALUE: print an INI line, refusing values that would inject new lines.
kv() {
  [[ $2 != *[$'\r\n']* ]] || die "the value for '$1' contains a line break"
  printf '%s = %s\n' "$1" "$2"
}

# The layer built from environment variables (highest priority).
# shellcheck disable=SC2154 # FALCON_CLIENT_* are set via load_secret
env_layer() {
  local api=${FALCON_API_BASE_URL%/}
  printf '[Settings]\n'
  kv api_url "${api}/sensors/entities/datafeed/v2"
  kv request_token_url "${api}/oauth2/token"
  kv client_id "$FALCON_CLIENT_ID"
  kv client_secret "$FALCON_CLIENT_SECRET"
  if [[ -n ${FALCON_APP_ID:-} ]]; then kv app_id "$FALCON_APP_ID"; fi
  if [[ -n ${FALCON_HTTP_PROXY:-} ]]; then kv http_proxy "$FALCON_HTTP_PROXY"; fi
  if [[ -n ${FALCON_SYSLOG_HOST:-} ]]; then
    printf '[Syslog]\n'
    kv send_to_syslog_server true
    kv host "$FALCON_SYSLOG_HOST"
    kv port "${FALCON_SYSLOG_PORT:-514}"
    kv protocol "${FALCON_SYSLOG_PROTOCOL:-udp}"
  fi
}

# merge_ini BASE LAYER...: print BASE with the layers applied in order. Keys
# that exist are replaced in place, new keys go after the last key of their
# section, new sections are appended. Comments and layout of BASE are kept.
merge_ini() {
  local base=$1
  shift
  awk -v base="$base" '
    function trim(s) { gsub(/^[ \t\r]+|[ \t\r]+$/, "", s); return s }
    function is_header(l) { return l ~ /^[ \t]*\[[^]]+\][ \t\r]*$/ }
    function name_of(l) { sub(/^[ \t]*\[/, "", l); sub(/\][ \t\r]*$/, "", l); return trim(l) }
    function is_kv(l) { return l !~ /^[ \t]*[#;]/ && index(l, "=") > 0 }
    function key_of(l) { return trim(substr(l, 1, index(l, "=") - 1)) }
    function flush(   i, last, k, n) {
      if (!pending) return
      last = 0
      for (i = 1; i <= nbuf; i++) {
        if (!is_kv(buf[i])) continue
        k = key_of(buf[i])
        if ((cur SUBSEP k) in val) { buf[i] = k " = " val[cur SUBSEP k]; done[cur SUBSEP k] = 1 }
        last = i
      }
      for (i = 1; i <= last; i++) print buf[i]
      for (n = 1; n <= nkeys[cur]; n++) {
        k = order[cur, n]
        if (!((cur SUBSEP k) in done)) { print k " = " val[cur SUBSEP k]; done[cur SUBSEP k] = 1 }
      }
      for (i = last + 1; i <= nbuf; i++) print buf[i]
      pending = 0; nbuf = 0
    }
    FILENAME != base {
      if (FNR == 1) sec = ""
      if ($0 ~ /^[ \t\r]*$/ || $0 ~ /^[ \t]*[#;]/) next
      if (is_header($0)) {
        sec = name_of($0)
        if (!(sec in wanted)) { wanted[sec] = 1; sections[++nsec] = sec }
        next
      }
      if (sec == "" || !is_kv($0)) {
        printf "%s:%d: expected [section] or key = value\n", FILENAME, FNR > "/dev/stderr"
        failed = 1
        exit 1
      }
      k = key_of($0)
      if (!((sec SUBSEP k) in val)) order[sec, ++nkeys[sec]] = k
      val[sec SUBSEP k] = trim(substr($0, index($0, "=") + 1))
      next
    }
    is_header($0) { flush(); cur = name_of($0); present[cur] = 1; pending = (cur in wanted); print; next }
    pending { buf[++nbuf] = $0; next }
    { print }
    END {
      if (failed) exit 1
      flush()
      for (s = 1; s <= nsec; s++) {
        if (sections[s] in present) continue
        printf "\n[%s]\n", sections[s]
        for (n = 1; n <= nkeys[sections[s]]; n++) {
          k = order[sections[s], n]
          print k " = " val[sections[s] SUBSEP k]
        }
      }
    }' "$@" "$base"
}

# ini_get SECTION KEY: value of KEY in [SECTION] of the rendered config.
ini_get() {
  awk -v s="$1" -v k="$2" '
    /^[ \t]*\[/ { sec = $0; gsub(/^[ \t]*\[|\][ \t\r]*$/, "", sec); next }
    sec == s && $0 !~ /^[ \t]*[#;]/ && index($0, "=") {
      key = substr($0, 1, index($0, "=") - 1); gsub(/^[ \t]+|[ \t]+$/, "", key)
      if (key == k) { v = substr($0, index($0, "=") + 1); gsub(/^[ \t\r]+|[ \t\r]+$/, "", v); print v; exit }
    }' "$CONFIG"
}

# The connector checks a TCP syslog target only at start-up and, when it is
# unreachable, keeps running without forwarding anything. Fail fast instead,
# so that Docker or Kubernetes restart the container with back-off.
check_syslog() {
  local enabled host port proto
  enabled=$(ini_get Syslog send_to_syslog_server)
  proto=$(ini_get Syslog protocol)
  [[ ${enabled,,} == true && ${proto,,} == tcp ]] || return 0
  host=$(ini_get Syslog host)
  port=$(ini_get Syslog port)
  # shellcheck disable=SC2016 # $1/$2 are expanded by the inner bash
  if ! timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null; then
    die "syslog target ${host}:${port}/tcp is not reachable"
  fi
}

main() {
  load_secret FALCON_CLIENT_ID
  load_secret FALCON_CLIENT_SECRET
  [[ -n ${FALCON_API_BASE_URL:-} ]] || die "set FALCON_API_BASE_URL, e.g. https://api.eu-1.crowdstrike.com"
  [[ $FALCON_API_BASE_URL == https://* ]] || die "FALCON_API_BASE_URL must start with https://"

  local format=${FALCON_FORMAT:-cef} base
  case $format in
    json) base="${PKG_ETC}/cs.falconhoseclient.cfg" ;;
    cef) base="${PKG_ETC}/cs.falconhoseclient.cef.cfg" ;;
    leef) base="${PKG_ETC}/cs.falconhoseclient.leef.cfg" ;;
    *) die "FALCON_FORMAT must be json, cef or leef, not '${format}'" ;;
  esac
  [[ -r $base ]] || die "${base} not found: is the CrowdStrike package installed?"
  [[ -w $DATA_DIR ]] || die "${DATA_DIR} is not writable by UID $(id -u): check the volume ownership"
  [[ -w $RUN_DIR ]] || die "${RUN_DIR} is not writable: mount a tmpfs owned by UID 10001 there (docker: --tmpfs /run/falcon:uid=10001,gid=10001,mode=0700)"

  umask 077
  # DetectionSummaryEvent was retired in September 2025; packages that predate
  # EppDetectionSummaryEvent deliver no endpoint detections.
  if ! grep -Eq '^[[:space:]]*EppDetectionSummaryEvent[[:space:]]*=' "$base"; then
    log "WARNING: this connector package predates EppDetectionSummaryEvent: install a recent one"
  fi
  local -a layers=()
  local f extra=0
  for f in "$OVERLAY_DIR"/*.cfg; do
    if [[ -f $f ]]; then
      layers+=("$f")
      extra=$((extra + 1))
    fi
  done

  local env_ini
  env_ini=$(env_layer)
  rm -f -- "$CONFIG"
  merge_ini "$base" "${layers[@]}" <(printf '%s\n' "$env_ini") >"$CONFIG"
  check_syslog

  log "format=${format} api=${FALCON_API_BASE_URL%/} syslog=${FALCON_SYSLOG_HOST:-off} conf.d=${extra} file(s)"
  # The connector reads credentials from the rendered file, not from the environment.
  unset FALCON_CLIENT_ID FALCON_CLIENT_SECRET FALCON_CLIENT_ID_FILE FALCON_CLIENT_SECRET_FILE env_ini
  exec "$CONNECTOR" -nodaemon -config="$CONFIG"
}

main "$@"
