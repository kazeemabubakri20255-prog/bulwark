#!/usr/bin/env bash
# Phase 5 gate (make dash-smoke): every block can be traced to its reasons in the dashboard,
# and the dashboard's controls really reach the firewall.
set -euo pipefail
cd "$(dirname "$0")/.."

DC="docker compose"
SSH_IP=172.31.0.10
DASH="http://127.0.0.1:${BULWARK_DASHBOARD_PORT:-3000}"
FAILS=()

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
on()   { local svc=$1 idx=$2; shift 2; $DC exec -T --index "$idx" "$svc" "$@"; }
ip_of() { on "$1" "$2" sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1" | tr -d '\r'; }
banned() { $DC exec -T edge nft list set inet bulwark blocklist_v4 | grep -q "$1 "; }
check() { if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; FAILS+=("$1"); fi; }

# box 17 (earlier gates use 1-16)
$DC up -d --no-recreate --no-build --scale attacker=17 attacker >/dev/null 2>&1
sleep 3
A17=$(ip_of attacker 17)
if ! $DC exec -T ingest python - "$(date +%s)" "$A17" < scripts/check_fresh.py; then exit 1; fi
$DC exec -T responder bulwark-responder ctl mode enforce >/dev/null

step "Hydra from box 17 ($A17)"
on attacker 17 timeout 30 hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 -q "ssh://$SSH_IP" >/dev/null 2>&1 || true
for _ in $(seq 1 15); do banned "$A17" && break; sleep 1; done
check "box 17 is banned at the edge" 'banned "$A17"'

step "Dashboard at $DASH"
if ! python3 scripts/check_dashboard.py "$DASH" "$A17"; then FAILS+=("dashboard checks"); fi
check "box 17 is out of the nftables blocklist after the dashboard unblock" '! banned "$A17"'

step "A forged command is refused"
$DC exec -T redis redis-cli XADD bulwark:commands '*' command \
  "{\"id\":\"forged\",\"cmd\":\"mode\",\"arg\":\"paused\",\"at\":\"$(date -u +%FT%TZ)\"}" sig 00 >/dev/null
sleep 2
check "the responder refused it and stayed in enforce" \
  '[ "$($DC exec -T responder bulwark-responder ctl mode | tr -d "\r")" = "enforce" ] &&
   $DC exec -T redis redis-cli XREVRANGE bulwark:actions + - COUNT 5 | grep -q "bad or missing signature"'

if [ ${#FAILS[@]} -gt 0 ]; then
  printf '\nFAIL (%d):\n' "${#FAILS[@]}"; printf '  - %s\n' "${FAILS[@]}"; exit 1
fi
echo -e "\nPASS: blocks trace to their reasons in the dashboard, and its controls reach the firewall"
