#!/bin/sh
set -eu
: "${OUTSIDE_NET:?}" "${EDGE_INSIDE_IP:?}"

# Replies to the outside network must go back through the edge firewall.
ip route replace "$OUTSIDE_NET" via "$EDGE_INSIDE_IP"

exec nginx -g 'daemon off;'
