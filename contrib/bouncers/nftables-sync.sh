#!/usr/bin/env bash
# Sync AgentMirage's live blocklist into Linux nftables (L3/L4 drop) with ETag caching.
# Run from cron or a systemd timer every 1-5 minutes:
#   AGENTMIRAGE_URL=http://127.0.0.1:8140 AGENTMIRAGE_FEED_TOKEN=secret /usr/local/bin/nftables-sync.sh
set -euo pipefail

BASE_URL="${AGENTMIRAGE_URL:-http://127.0.0.1:8140}"
TOKEN="${AGENTMIRAGE_FEED_TOKEN:-}"
CATEGORY="${AGENTMIRAGE_CATEGORY:-}"       # optional, e.g. ai_framework,attacker
STATE_DIR="${STATE_DIR:-/var/cache/agentmirage-nft}"
mkdir -p "$STATE_DIR"

AUTH_HEADER=()
[[ -n "$TOKEN" ]] && AUTH_HEADER=(-H "Authorization: Bearer $TOKEN")
QUERY=""
[[ -n "$CATEGORY" ]] && QUERY="?category=${CATEGORY}"

# Ensure table, sets, and input drop chain exist (idempotent).
nft -f - <<'EOF'
table inet agentmirage {
    set blocked_v4 { type ipv4_addr; flags interval; }
    set blocked_v6 { type ipv6_addr; flags interval; }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @blocked_v4 drop
        ip6 saddr @blocked_v6 drop
    }
}
EOF

sync_family() {
    local fam="$1" set_name="$2"
    local etag_file="$STATE_DIR/v${fam}.etag"
    local body_file="$STATE_DIR/v${fam}.txt"
    local hdr_file="$STATE_DIR/v${fam}.hdr"
    local extra=()
    [[ -f "$etag_file" ]] && extra+=(-H "If-None-Match: $(cat "$etag_file")")

    local code
    code=$(curl -fsS -o "$body_file.new" -D "$hdr_file" -w "%{http_code}" \
        "${AUTH_HEADER[@]}" "${extra[@]}" "${BASE_URL}/feed/blocked-v${fam}.txt${QUERY}")

    if [[ "$code" == "304" ]]; then
        rm -f "$body_file.new"
        return 0
    fi

    mv "$body_file.new" "$body_file"
    awk -F': ' 'tolower($1)=="etag"{gsub(/\r/,"",$2); print $2}' "$hdr_file" > "$etag_file" || true

    local elems
    elems=$(grep -v '^#' "$body_file" | awk 'NF' | paste -sd, -)
    if [[ -n "$elems" ]]; then
        nft -f - <<EOF
flush set inet agentmirage ${set_name}
add element inet agentmirage ${set_name} { ${elems} }
EOF
    else
        nft flush set inet agentmirage "${set_name}"
    fi
}

sync_family 4 blocked_v4
sync_family 6 blocked_v6
