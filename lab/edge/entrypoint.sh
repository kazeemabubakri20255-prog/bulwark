#!/bin/sh
# Loads the edge ruleset and stays up. Forwarding is enabled through
# the compose `sysctls` setting (net.ipv4.ip_forward=1).
set -eu

: "${OUTSIDE_NET:?}" "${OFFICE_NET:?}" "${INSIDE_NET:?}" "${SSH_TARGET_IP:?}" "${WEB_TARGET_IP:?}"

sed -e "s|\${OUTSIDE_NET}|$OUTSIDE_NET|g" \
    -e "s|\${OFFICE_NET}|$OFFICE_NET|g" \
    -e "s|\${INSIDE_NET}|$INSIDE_NET|g" \
    -e "s|\${SSH_TARGET_IP}|$SSH_TARGET_IP|g" \
    -e "s|\${WEB_TARGET_IP}|$WEB_TARGET_IP|g" \
    /etc/bulwark/ruleset.nft.tmpl > /etc/bulwark/ruleset.nft

nft -f /etc/bulwark/ruleset.nft
echo "edge: ruleset loaded"
nft list table inet bulwark

# Stay alive; react to `docker stop` promptly.
trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
