#!/bin/sh
set -eu
: "${INSIDE_NET:?}"
# The edge's address on this box's network (outside or office).
GATEWAY="${EDGE_GW:-${EDGE_OUTSIDE_IP:?}}"

# The only way to the targets is through the edge firewall.
ip route replace "$INSIDE_NET" via "$GATEWAY"

trap 'exit 0' TERM INT
while :; do sleep 3600 & wait $!; done
