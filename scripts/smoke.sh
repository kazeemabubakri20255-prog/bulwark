#!/usr/bin/env bash
# Phase 1 gate (make smoke)
set -euo pipefail
cd "$(dirname "$0")/.."

DC="docker compose"

# this check attacks on purpose; don't let the responder ban its own attacker boxes
ctl() { $DC exec -T -e BULWARK_ACTOR=smoke responder bulwark-responder ctl "$@"; }
PREV_MODE=$(ctl mode | tr -d '\r')
ctl mode dry-run
trap 'ctl mode "$PREV_MODE" >/dev/null' EXIT
SSH_IP=172.31.0.10
WEB_IP=172.31.0.20
GOOD_USER=alice
GOOD_PASS="${LAB_GOOD_PASS:-Sunflower-42}"
RESILIENCE_COUNT=3

attack() { $DC exec -T attacker "$@"; }
step()   { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
http()   { attack curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@" || true; }

step "Waiting for the lab to be healthy"
for _ in $(seq 1 60); do
  if $DC exec -T ingest python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)" 2>/dev/null; then
    break
  fi
  sleep 2
done

ATTACKER_IP=$($DC exec -T attacker sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1" | tr -d '\r')
SINCE=$(date +%s)
echo "attacker IP: $ATTACKER_IP"

step "Edge firewall: unpublished ports must be unreachable"
code=$(http http://172.31.0.21:8000/healthz)
if [ "$code" != "000" ]; then echo "FAIL: webapp reachable directly (HTTP $code)"; exit 1; fi
echo "ok: webapp:8000 blocked from outside"

step "SSH: brute force, then a correct login"
attack timeout 60 hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 -q "ssh://$SSH_IP" >/dev/null 2>&1 || true
attack timeout 30 hydra -l "$GOOD_USER" -p "$GOOD_PASS" -t 1 -q "ssh://$SSH_IP" >/dev/null 2>&1 || true

step "Web login: failures, then success"
for u in alice bob nobody; do echo "POST /login $u -> $(http -d "username=$u&password=wrong" "http://$WEB_IP/login")"; done
echo "POST /login $GOOD_USER (correct) -> $(http -d "username=$GOOD_USER&password=$GOOD_PASS" "http://$WEB_IP/login")"

step "API auth: invalid user, wrong password, success"
J='-H content-type:application/json'
echo "invalid user  -> $(http $J -d '{"username":"ghost","password":"x"}' "http://$WEB_IP/api/v1/auth/token")"
echo "wrong password-> $(http $J -d '{"username":"bob","password":"x"}' "http://$WEB_IP/api/v1/auth/token")"
echo "correct       -> $(http $J -d "{\"username\":\"$GOOD_USER\",\"password\":\"$GOOD_PASS\"}" "http://$WEB_IP/api/v1/auth/token")"

step "Resilience: collector down while attacks continue"
$DC stop collector >/dev/null 2>&1
for i in $(seq 1 $RESILIENCE_COUNT); do http -d "username=resilience-$i&password=x" "http://$WEB_IP/login" >/dev/null; done
sleep 2
$DC start collector >/dev/null 2>&1
echo "collector restarted; waiting for the shipper to resend"
sleep 8

step "Checking the event stream"
$DC exec -T -e RESILIENCE_COUNT=$RESILIENCE_COUNT ingest python - "$SINCE" "$ATTACKER_IP" < scripts/check_stream.py
