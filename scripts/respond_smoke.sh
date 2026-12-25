#!/usr/bin/env bash
# Phase 4 gate (make respond-smoke): real bans, account lock, unblock, kill switch, alerts.
set -euo pipefail
cd "$(dirname "$0")/.."

DC="docker compose"
SSH_IP=172.31.0.10
WEB_IP=172.31.0.20
FAILS=()

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
on()   { local svc=$1 idx=$2; shift 2; $DC exec -T --index "$idx" "$svc" "$@"; }
ip_of() { on "$1" "$2" sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1" | tr -d '\r'; }
code() { local svc=$1 idx=$2; shift 2; on "$svc" "$idx" curl -s -o /dev/null -w '%{http_code}' --max-time 4 "$@" || true; }
ctl()  { $DC exec -T -e BULWARK_ACTOR=respond-smoke responder bulwark-responder ctl "$@"; }
banned() { $DC exec -T edge nft list set inet bulwark blocklist_v4 | grep -q "$1 "; }
check() { if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; FAILS+=("$1"); fi; }

# boxes 10-16 (make smoke uses 1, make detect-smoke uses 2-9)
$DC up -d --no-recreate --no-build --scale attacker=16 --scale benign=2 attacker benign >/dev/null 2>&1
sleep 3
for i in 10 11 12 13 14 15 16; do declare "A$i=$(ip_of attacker $i)"; done
SINCE=$(date +%s)
if ! $DC exec -T ingest python - "$SINCE" "$A10,$A11,$A12,$A13,$A14,$A15,$A16" < scripts/check_fresh.py; then exit 1; fi
ctl mode enforce >/dev/null
ALERTS_BEFORE=$($DC exec -T ingest python -c "import json,urllib.request; print(len(json.load(urllib.request.urlopen('http://notify-sink:8080/requests'))))" | tr -d '\r')

step "Ban: Hydra from box 10 ($A10)"
on attacker 10 timeout 30 hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 -q "ssh://$SSH_IP" >/dev/null 2>&1 || true
for _ in $(seq 1 15); do banned "$A10" && break; sleep 1; done
check "box 10 is in the nftables blocklist" 'banned "$A10"'
check "box 10 can no longer reach the web login" '[ "$(code attacker 10 http://$WEB_IP/login)" = "000" ]'
check "box 10 can no longer reach SSH" '! on attacker 10 timeout 4 bash -c "</dev/tcp/$SSH_IP/22" 2>/dev/null'
check "box 11 (never attacked) still gets in" '[ "$(code attacker 11 http://$WEB_IP/login)" = "200" ]'
check "office users still get in" '[ "$(code benign 1 http://$WEB_IP/login)" = "200" ]'
$DC exec -T edge nft list set inet bulwark blocklist_v4 | grep -o "$A10 timeout [^ ]*" || true

step "Account takeover: user05 attacked from boxes 12-14, then box 15 logs in"
for i in 12 13 14; do
  for n in 1 2 3; do code attacker $i -d "username=user05&password=guess$i$n" "http://$WEB_IP/login" >/dev/null; done
done
echo "box 15 login with the right password: $(code attacker 15 -d 'username=user05&password=Office-05!' "http://$WEB_IP/login")"
sleep 3
check "user05 is locked (right password refused from the office)" \
  '[ "$(code benign 1 -d "username=user05&password=Office-05!" http://$WEB_IP/login)" = "401" ]'
ctl unlock user05
check "after ctl unlock, user05 can log in again" \
  '[ "$(code benign 1 -d "username=user05&password=Office-05!" http://$WEB_IP/login)" = "200" ]'

step "Unblock box 10 by hand"
ctl unblock "$A10"
check "box 10 is out of the blocklist" '! banned "$A10"'
check "box 10 can reach the web login again" '[ "$(code attacker 10 http://$WEB_IP/login)" = "200" ]'

step "Kill switch: paused responder, Hydra from box 16 ($A16)"
ctl mode paused
on attacker 16 timeout 20 hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 -q "ssh://$SSH_IP" >/dev/null 2>&1 || true
sleep 4
check "box 16 was not banned while paused" '! banned "$A16"'
ctl mode enforce

step "Audit trail and alerts"
if ! $DC exec -T ingest python - "$SINCE" "$A10" "$A16" "$ALERTS_BEFORE" < scripts/check_response.py; then FAILS+=("audit/alerts"); fi

if [ ${#FAILS[@]} -gt 0 ]; then
  printf '\nFAIL (%d):\n' "${#FAILS[@]}"; printf '  - %s\n' "${FAILS[@]}"; exit 1
fi
echo -e "\nPASS: attackers banned at the edge, account locked, undo and kill switch work"
