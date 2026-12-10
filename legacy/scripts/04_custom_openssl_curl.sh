#!/bin/bash
set -euo pipefail
# ALPN probe only; this does not validate HTTP/2 or certificate trust.
INPUT_TXT="${INPUT_TXT:-domains_for_httpx.txt}"
DICT_JSON="${DICT_JSON:-custom_dict.json}"
PROBE_TIMEOUT="${PROBE_TIMEOUT:-10}"
for tool in openssl timeout awk jq mktemp grep date; do command -v "$tool" >/dev/null; done
mkdir -p alpn_evidence
run=$(mktemp -d alpn_evidence/run-XXXXXXXX)
openssl version -a >"$run/engine.txt"
records="$run/observations.jsonl"
: >"$records"
index=0
while IFS= read -r host || [ -n "$host" ]; do
    host="${host%$'\r'}"
    [ -n "$host" ] || continue
    if [[ ! "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]]; then
        printf 'Invalid DNS hostname: %s\n' "$host" >&2
        exit 2
    fi
    index=$((index + 1))
    stamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    set +e
    # Allowlisted diagnostic lines exclude master secrets and session tickets.
    timeout "$PROBE_TIMEOUT" openssl s_client -connect "$host:443" \
        -servername "$host" -alpn 'h2,http/1.1' -no_ticket </dev/null 2>&1 |
        awk '/^New, TLS/ || /^ALPN protocol:/ || /^No ALPN negotiated/ {print}' >"$run/$index.summary"
    codes=("${PIPESTATUS[@]}")
    set -e
    [ "${codes[1]}" -eq 0 ] || exit "${codes[1]}"
    printf '%s\n' "${codes[0]}" >"$run/$index.exit"
    selected=$(awk '/^ALPN protocol:/ {print $3; exit}' "$run/$index.summary")
    state=unknown
    if [ "${codes[0]}" -eq 0 ] && grep -q '^New, TLS' "$run/$index.summary"; then
        if [[ "$selected" == h2 || "$selected" == http/1.1 ]]; then state=selected
        elif grep -q '^No ALPN negotiated' "$run/$index.summary"; then state=none; fi
    fi
    jq -nc --arg host "$host" --arg alpn "$selected" --arg state "$state" \
        --arg time "$stamp" --arg ref "$run/$index.summary" --argjson code "${codes[0]}" \
        '{host:$host,alpn:(if $state=="selected" then $alpn else "N/A" end),
          alpn_status:$state,alpn_offered:["h2","http/1.1"],observed_at:$time,
          exit_code:$code,evidence_ref:$ref}' >>"$records"
done <"$INPUT_TXT"
jq -s 'map({key:.host,value:{alpn,alpn_status,evidence_ref}})|from_entries' "$records" >"$DICT_JSON"
printf 'ALPN observations: %s\n' "$records"
