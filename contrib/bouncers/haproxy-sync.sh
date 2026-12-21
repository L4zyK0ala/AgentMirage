#!/usr/bin/env bash
# Zero-reload HAProxy Runtime API blocklist sync (requires socat and stats socket level admin).
# In haproxy.cfg:
#   global
#       stats socket /run/haproxy/admin.sock mode 660 level admin
#   frontend https_in
#       acl agentmirage_blocked src -f /etc/haproxy/agentmirage-blocked.lst
#       http-request deny deny_status 403 if agentmirage_blocked
set -euo pipefail

BASE_URL="${AGENTMIRAGE_URL:-http://127.0.0.1:8140}"
TOKEN="${AGENTMIRAGE_FEED_TOKEN:-}"
SOCK="${HAPROXY_SOCK:-/run/haproxy/admin.sock}"
ACL_FILE="${HAPROXY_ACL_FILE:-/etc/haproxy/agentmirage-blocked.lst}"

AUTH_HEADER=()
[[ -n "$TOKEN" ]] && AUTH_HEADER=(-H "Authorization: Bearer $TOKEN")

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
curl -fsS "${AUTH_HEADER[@]}" "${BASE_URL}/feed/blocked.txt" | grep -v '^#' | awk 'NF' > "$TMP"

# Persist for next reload and atomically swap in-memory ACL via Runtime API.
cp "$TMP" "$ACL_FILE"
{
    echo "prepare acl ${ACL_FILE}"
    while IFS= read -r ip; do
        echo "add acl ${ACL_FILE} ${ip}"
    done < "$TMP"
    echo "commit acl ${ACL_FILE}"
} | socat - "UNIX-CONNECT:${SOCK}" >/dev/null
