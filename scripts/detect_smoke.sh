#!/usr/bin/env bash
# Phase 2 and 3 gates: real attacks against the lab must fire the right rules
# and get the right verdicts; real-looking normal users must trigger nothing.  Run with `make detect-smoke`
# after `make lab`.
set -euo pipefail
cd "$(dirname "$0")/.."

DC="docker compose"
SSH_IP=172.31.0.10
WEB_IP=172.31.0.20
J='-H content-type:application/json'

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
on()   { local svc=$1 idx=$2; shift 2; $DC exec -T --index "$idx" "$svc" "$@"; }
ip_of() { on "$1" "$2" sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1" | tr -d '\r'; }
post()  { local svc=$1 idx=$2; shift 2; on "$svc" "$idx" curl -s -o /dev/null --max-time 5 "$@" || true; }

step "Scaling up: attacker boxes 2-9 (distinct IPs; box 1 belongs to make smoke) and 2 normal-user boxes"
$DC up -d --no-recreate --no-build --scale attacker=9 --scale benign=2 attacker benign >/dev/null 2>&1
sleep 3
for i in 2 3 4 5 6 7 8 9; do declare "A$i=$(ip_of attacker $i)"; done
B1=$(ip_of benign 1); B2=$(ip_of benign 2)
SINCE=$(date +%s)

# Cooldowns (up to 30 min) deliberately stop repeat alerts for an IP that was
# just reported, so a rerun right after a previous run would see nothing new.
if ! $DC exec -T ingest python - "$SINCE" "$A2,$A3,$A4,$A5,$A6,$A7,$A8,$A9,$B1,$B2" < scripts/check_fresh.py; then exit 1; fi

step "S1 fast SSH brute force   (attacker 2, $A2)"
on attacker 2 timeout 90 hydra -L /wordlists/users.txt -P /wordlists/passwords.txt -t 4 -q "ssh://$SSH_IP" >/dev/null 2>&1 || true

step "S3 distributed attack on 'carol'   (attackers 5-9, 3 tries each)"
for i in 5 6 7 8 9; do
  on attacker "$i" sh -c "printf 'winter1\nsummer2\nautumn3\n' > /tmp/p3; timeout 40 hydra -l carol -P /tmp/p3 -t 1 -q ssh://$SSH_IP" >/dev/null 2>&1 &
done
wait

step "S4 credential stuffing on the API   (attacker 3, $A3)"
for n in $(seq -w 1 15); do post attacker 3 $J -d "{\"username\":\"user$n\",\"password\":\"Leaked-$n\"}" "http://$WEB_IP/api/v1/auth/token"; done
for n in 1 2 3 4 5; do post attacker 3 $J -d "{\"username\":\"leaked$n\",\"password\":\"x\"}" "http://$WEB_IP/api/v1/auth/token"; done

step "S5 brute force, then the right password   (attacker 4, $A4)"
for n in $(seq 1 12); do post attacker 4 -d "username=alice&password=guess$n" "http://$WEB_IP/login"; done
post attacker 4 -d "username=alice&password=${LAB_GOOD_PASS:-Sunflower-42}" "http://$WEB_IP/login"

step "S6 normal user mistypes 5 times, then logs in   (benign 1, $B1)"
for n in 1 2 3 4 5; do post benign 1 -d "username=bob&password=typo$n" "http://$WEB_IP/login"; sleep 1; done
post benign 1 -d "username=bob&password=${LAB_BOB_PASS:-Riverbank-17}" "http://$WEB_IP/login"

step "S7 office of 20 behind one NAT IP, 5 typos   (benign 2, $B2)"
for n in $(seq -w 1 20); do
  if [ $((10#$n % 4)) -eq 1 ]; then post benign 2 -d "username=user$n&password=oops" "http://$WEB_IP/login"; fi
  post benign 2 -d "username=user$n&password=Office-$n!" "http://$WEB_IP/login"
done

sleep 3
step "Checking detections"
ROLES="S1=$A2 S3=$A5,$A6,$A7,$A8,$A9 S4=$A3 S5=$A4 S6=$B1 S7=$B2"
$DC exec -T ingest python - "$SINCE" $ROLES < scripts/check_detections.py

step "Checking the scorer's decisions (Phase 3)"
sleep 1
$DC exec -T ingest python - "$SINCE" $ROLES < scripts/check_decisions.py
