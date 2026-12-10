#!/bin/bash
set -u
out="${1:-/work/preflight}"
mkdir -p "$out"
failed=0
for tool in bash cut tr grep sort awk wc jq openssl curl zgrab2 httpx timeout; do
    if command -v "$tool" >"$out/$tool.path" 2>"$out/$tool.path.stderr"; then
        printf '0\n' >"$out/$tool.path.exit"
    else
        printf '1\n' >"$out/$tool.path.exit"
        printf 'MISSING: %s\n' "$tool"
        failed=1
    fi
done
capture() {
    local label="$1" code
    shift
    "$@" >"$out/$label.stdout" 2>"$out/$label.stderr"
    code=$?
    printf '%s\n' "$code" >"$out/$label.exit"
    if [ "$code" -ne 0 ]; then failed=1; fi
}
capture openssl-version openssl version -a
capture openssl-providers openssl list -providers
capture httpx-version httpx -version
capture jq-version jq --version
capture zgrab2-help zgrab2 --help
capture zgrab2-tls-help zgrab2 tls --help
cp /opt/collector/provenance/*.txt "$out/"
sha256sum /usr/local/bin/zgrab2 /usr/local/bin/httpx /usr/bin/openssl >"$out/binaries.sha256"
dpkg-query -W >"$out/packages.txt"
printf 'Preflight complete; failed=%s; artifacts=%s\n' "$failed" "$out"
exit "$failed"
