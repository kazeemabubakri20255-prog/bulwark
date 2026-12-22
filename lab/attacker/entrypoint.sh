#!/bin/sh
set -eu
: "${INSIDE_NET:?}" "${EDGE_OUTSIDE_IP:?}"

# The only way to the targets is through the edge firewall.
ip route replace "$INSIDE_NET" via "$EDGE_OUTSIDE_IP"

trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
