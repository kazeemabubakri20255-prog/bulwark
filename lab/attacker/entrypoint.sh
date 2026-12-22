#!/bin/sh
set -eu
: "${INSIDE_NET:?}"
GATEWAY="${EDGE_GW:-${EDGE_OUTSIDE_IP:?}}"

ip route replace "$INSIDE_NET" via "$GATEWAY"

trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
