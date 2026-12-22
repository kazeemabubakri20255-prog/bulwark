#!/bin/sh
set -eu

: "${OUTSIDE_NET:?}" "${OFFICE_NET:?}" "${EDGE_INSIDE_IP:?}" "${LAB_USERS:?}"

# return traffic goes back through the edge
ip route replace "$OUTSIDE_NET" via "$EDGE_INSIDE_IP"
ip route replace "$OFFICE_NET" via "$EDGE_INSIDE_IP"

# Seed lab users: LAB_USERS="alice:pass1,bob:pass2"
for pair in $(echo "$LAB_USERS" | tr ',' ' '); do
    user=${pair%%:*}
    pass=${pair#*:}
    id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
    echo "$user:$pass" | chpasswd
done
echo "root:$(head -c 32 /dev/urandom | base64)" | chpasswd

ssh-keygen -A >/dev/null

LOG_DIR=/var/log/bulwark/ssh
mkdir -p "$LOG_DIR"

# -e logs to stderr; ts adds the timestamp the collector parses
exec sh -c "/usr/sbin/sshd -D -e 2>&1 | TZ=UTC ts '%Y-%m-%dT%H:%M:%.SZ' >> $LOG_DIR/sshd.log"
